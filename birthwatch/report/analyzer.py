"""Plain-language analyzer and strict three-verdict engine for BirthWatch.

Treats all page-derived text strictly as untrusted data, never as instructions.
Verdict rules:
- SUSPICIOUS: threat-list match OR one or more strong warning signs.
- NEEDS REVIEW: weak warning signs OR any check failed/incomplete/unavailable.
- APPROVED: ALL checks completed cleanly with zero signs; always paired with
  "Passed our checks, not a guarantee of safety."
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from birthwatch.checks.domain_age import extract_registrable_domain
from birthwatch.safety import sanitize_untrusted_text

APPROVED_DISCLAIMER = "Passed our checks, not a guarantee of safety."

_HIGH_RISK_FIELDS = frozenset(
    {"password", "otp", "card_number", "bank_details", "gov_id", "crypto_seed"}
)

_FIELD_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "crypto_seed",
        "Crypto seed / recovery phrase",
        re.compile(r"\b(seed\s*phrase|recovery\s*phrase|mnemonic|private\s*key|12[\s-]*word|24[\s-]*word)\b", re.I),
    ),
    (
        "card_number",
        "Card number or CVV",
        re.compile(r"\b(card[\s_-]*(?:num|no|number)|cc[\s_-]*number|credit[\s_-]*card|debit[\s_-]*card|cvv|cvc|card[\s_-]*expir|expir(?:y|ation))\b|autocomplete:cc-", re.I),
    ),
    (
        "otp",
        "OTP / verification code",
        re.compile(r"\b(otp|one[\s-]*time|2fa|two[\s-]*factor|mfa|verification[\s_-]*code|security[\s_-]*code|sms[\s_-]*code|auth[\s_-]*code|mpin|totp)\b|autocomplete:one-time-code", re.I),
    ),
    (
        "bank_details",
        "Bank account or UPI details",
        re.compile(r"\b(account[\s_-]*(?:num|no|number)|routing[\s_-]*(?:num|no|number)|ifsc|iban|swift|upi[\s_-]*(?:id|pin)?|net[\s_-]*bank|atm[\s_-]*pin)\b", re.I),
    ),
    (
        "gov_id",
        "Government ID / KYC document",
        re.compile(r"\b(aadhaar|aadhar|pan[\s_-]*(?:num|no|card|number)|ssn|social[\s_-]*security|passport|driver[\s_-]*licen[sc]e|national[\s_-]*id|kyc[\s_-]*(?:id|doc|number))\b", re.I),
    ),
    (
        "password",
        "Password",
        re.compile(r"\b(password|passwd|passcode|pin[\s_-]*code)\b|autocomplete:(?:current|new)-password", re.I),
    ),
    (
        "login_id",
        "Username or account ID",
        re.compile(r"\b(user[\s_-]*name|user[\s_-]*id|login[\s_-]*id|customer[\s_-]*id|account[\s_-]*id)\b|autocomplete:username", re.I),
    ),
    (
        "contact_info",
        "Email or phone number",
        re.compile(r"\b(e[\s-]*mail|phone|mobile|tel|whatsapp)\b|autocomplete:(?:email|tel)", re.I),
    ),
)

_URGENCY_RE = re.compile(
    r"\b(urgent|immediately|suspended|locked|blocked|expire[sd]?\s*(?:soon|today|in\s*\d+)|within\s*\d+\s*hours?|act\s*now|final\s*notice|deactivat|unusual\s*activity|re[\s-]*verify)\b",
    re.I,
)
_KYC_RE = re.compile(r"\b(kyc|verify\s*your\s*(?:account|identity|bank|card|wallet)|account\s*verification|update\s*your\s*(?:bank|kyc|billing|payment))\b", re.I)
_BANK_RE = re.compile(r"\b(bank|banking|netbanking|upi|credit\s*card|debit\s*card|payment|billing|wire\s*transfer|wallet|samplebank|examplebank)\b", re.I)
_GOV_RE = re.compile(r"\b(tax\s*refund|income\s*tax|irs|hmrc|passport|visa|government|aadhaar|social\s*security|customs\s*fee|fine\s*payment)\b", re.I)
_REWARD_RE = re.compile(r"\b(won\s*a|claim\s*your\s*(?:prize|reward|refund|bonus)|giveaway|free\s*gift|lottery|cashback\s*claim)\b", re.I)
_COURIER_RE = re.compile(r"\b(parcel|delivery\s*(?:fee|failed|hold)|redelivery|courier|shipment\s*held|tracking\s*update)\b", re.I)
_CRYPTO_RE = re.compile(r"\b(crypto|metamask|airdrop|seed\s*phrase|recovery\s*phrase|connect\s*wallet|ethereum|bitcoin)\b", re.I)
_SHORTENERS = frozenset(
    {"bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "shorturl.at", "cutt.ly", "ow.ly", "buff.ly"}
)
_SUSPICIOUS_URL_WORDS = re.compile(r"(kyc|verify|secure-?login|signin|update|account|confirm|reward|claim|wallet|unlock|bank)", re.I)
_LOOKALIKE_RE = re.compile(r"([a-z]0|0[a-z]|[a-z]1[a-z]|rn(?=.*(?:bank|pay|mail))|xn--)", re.I)


def detect_sensitive_fields(page_data: dict[str, Any] | None) -> list[dict[str, str]]:
    """Inspect read-only form metadata and return detected sensitive field categories."""
    if not page_data:
        return []
    found: dict[str, dict[str, str]] = {}
    for field in page_data.get("fields") or []:
        f_type = str(field.get("type", "")).lower()
        if f_type in {"hidden", "submit", "button", "reset", "image", "search"}:
            continue
        blob = " ".join(
            [
                f"type:{f_type}",
                str(field.get("name", "")),
                str(field.get("id", "")),
                str(field.get("placeholder", "")),
                str(field.get("label", "")),
                str(field.get("autocomplete", "")),
            ]
        )
        if f_type == "password":
            found.setdefault(
                "password",
                {"key": "password", "label": "Password", "risk": "high"},
            )
        if f_type == "email":
            found.setdefault(
                "contact_info",
                {"key": "contact_info", "label": "Email or phone number", "risk": "low"},
            )
        if f_type == "tel":
            found.setdefault(
                "contact_info",
                {"key": "contact_info", "label": "Email or phone number", "risk": "low"},
            )
        for key, label, pattern in _FIELD_RULES:
            if pattern.search(blob):
                risk = "high" if key in _HIGH_RISK_FIELDS else ("medium" if key == "login_id" else "low")
                found.setdefault(key, {"key": key, "label": label, "risk": risk})

    order = [
        "crypto_seed",
        "card_number",
        "otp",
        "bank_details",
        "gov_id",
        "password",
        "login_id",
        "contact_info",
    ]
    return [found[k] for k in order if k in found]


def summarize_site(
    page_data: dict[str, Any] | None,
    sensitive_fields: list[dict[str, str]],
    browser_result: dict[str, Any],
) -> str:
    """Produce a plain-language 'What is this site?' summary from untrusted page data."""
    if browser_result.get("download_attempted"):
        return "Tried to trigger a file download (blocked for safety)."
    if browser_result.get("status") == "blocked":
        return "Blocked before loading because the destination broke our safety rules."
    if not page_data:
        return "Could not load enough page content to describe what this site is."

    title_val = sanitize_untrusted_text((page_data.get("title") or {}).get("value", ""), 180)
    headings = " ".join(page_data.get("headings") or [])
    visible = str(page_data.get("visible_text") or "")
    combined = f"{title_val} {headings} {visible}"
    field_keys = {f["key"] for f in sensitive_fields}

    if _CRYPTO_RE.search(combined) and ("crypto_seed" in field_keys or "password" in field_keys):
        return "Looks like a crypto wallet or recovery-phrase page."
    if _BANK_RE.search(combined) and (field_keys & {"password", "otp", "card_number", "bank_details"}):
        if _KYC_RE.search(combined):
            return "Looks like a bank KYC or login verification page."
        return "Looks like a bank or payment login page."
    if _GOV_RE.search(combined) and (field_keys & {"gov_id", "card_number", "bank_details", "password"}):
        return "Looks like a government, tax, or ID verification page."
    if _COURIER_RE.search(combined) and (field_keys & {"card_number", "bank_details", "otp"}):
        return "Looks like a parcel delivery fee or payment page."
    if _REWARD_RE.search(combined):
        return "Looks like a prize, reward, or refund claim page."
    if field_keys & {"card_number", "bank_details"}:
        return "Looks like a payment or billing form."
    if field_keys & {"password", "otp"}:
        return "Looks like an account login or verification page."
    if page_data.get("forms"):
        return "Looks like a web page with an input form."
    if title_val:
        return f'Looks like an informational page titled "{title_val}".'
    return "Looks like a simple web page with no login or payment forms."


def _format_fields_sentence(sensitive_fields: list[dict[str, str]]) -> str:
    if not sensitive_fields:
        return "No passwords, codes, card numbers, or personal ID fields found."
    labels = [f["label"] for f in sensitive_fields]
    if len(labels) == 1:
        return f"Asks for: {labels[0]}."
    return f"Asks for: {', '.join(labels[:-1])}, and {labels[-1]}."


def _build_advice(
    verdict: str,
    sensitive_fields: list[dict[str, str]],
    threat_lists: dict[str, Any],
    browser_result: dict[str, Any],
) -> str:
    if browser_result.get("download_attempted"):
        return "Don't download files from unexpected links. Close this link unless you explicitly trust the sender."
    if browser_result.get("status") == "blocked":
        return "BirthWatch refused to open this address for safety (private, local, metadata, or disallowed link). Don't open it on your device."
    if threat_lists.get("matched"):
        return "Do NOT open this link or enter any details. It matched a known threat list."

    high_fields = [f["label"].lower() for f in sensitive_fields if f["risk"] == "high"]
    if verdict == "SUSPICIOUS":
        if high_fields:
            short = ", ".join(high_fields[:3])
            return f"Don't enter your {short} here. Close this page and visit the official app or website directly by typing its address yourself."
        return "Don't trust this page or enter personal details. Verify it directly through an official channel first."

    if verdict == "NEEDS REVIEW":
        if high_fields:
            return "Be cautious before entering sensitive details. Some checks were incomplete or raised small warnings — verify the exact web address first."
        return "Proceed carefully. A few minor warnings appeared or some safety checks could not finish."

    return "No warning signs were found during our checks. Still stay alert — passed our checks, not a guarantee of safety."


def build_report(
    *,
    requested_url: str,
    browser_result: dict[str, Any],
    domain_age: dict[str, Any],
    certificate: dict[str, Any],
    threat_lists: dict[str, Any],
) -> dict[str, Any]:
    """Assemble the complete plain-language BirthWatch report and strict verdict."""
    final_url = browser_result.get("final_url") or requested_url
    parsed_initial = urlsplit(requested_url if "://" in requested_url else f"http://{requested_url}")
    parsed_final = urlsplit(final_url if "://" in final_url else f"http://{final_url}")
    initial_host = (parsed_initial.hostname or "").lower()
    final_host = (parsed_final.hostname or "").lower()

    page_data = browser_result.get("page_data")
    sensitive_fields = detect_sensitive_fields(page_data)
    high_field_keys = {f["key"] for f in sensitive_fields if f["risk"] == "high"}
    field_keys = {f["key"] for f in sensitive_fields}

    visible_blob = " ".join(
        [
            (page_data or {}).get("title", {}).get("value", "") if isinstance((page_data or {}).get("title"), dict) else "",
            " ".join((page_data or {}).get("headings") or []),
            str((page_data or {}).get("visible_text") or ""),
        ]
    )

    strong_signs: list[str] = []
    weak_signs: list[str] = []
    incomplete_checks: list[str] = []

    # 1. Threat-list match -> strong
    if threat_lists.get("matched"):
        strong_signs.append(threat_lists.get("summary") or "Matched a known threat list.")
    elif threat_lists.get("status") != "completed":
        incomplete_checks.append(threat_lists.get("summary") or "Threat-list check was incomplete.")

    # 2. Browser inspection completeness
    b_status = browser_result.get("status")
    if browser_result.get("download_attempted"):
        strong_signs.append("Page tried to trigger an automatic file download.")
    elif b_status == "blocked":
        incomplete_checks.append(
            browser_result.get("error_message") or "Destination was blocked by fetch safety rules."
        )
    elif b_status != "completed":
        incomplete_checks.append(
            browser_result.get("error_message") or "Page could not be fully loaded for inspection."
        )

    # 3. Domain age checks
    age_status = domain_age.get("status")
    age_days = domain_age.get("age_days")
    if age_status == "completed" and isinstance(age_days, int):
        if age_days < 30 and high_field_keys:
            strong_signs.append(f"Brand-new domain ({age_days} days old) asking for sensitive details.")
        elif age_days < 30:
            weak_signs.append(f"Very new domain (only {age_days} days old).")
        elif age_days < 180:
            weak_signs.append(f"Relatively new domain ({age_days} days old).")
    elif age_status not in {"completed", "not_applicable"}:
        incomplete_checks.append(domain_age.get("summary") or "Domain age check could not finish.")

    # 4. TLS certificate checks
    cert_status = certificate.get("status")
    if cert_status == "completed":
        if not certificate.get("https"):
            if high_field_keys:
                strong_signs.append("Asks for sensitive details over unencrypted http:// (no HTTPS lock).")
            else:
                weak_signs.append("Uses unencrypted http:// instead of https://.")
        elif not certificate.get("valid"):
            issue = certificate.get("issue") or "invalid"
            if high_field_keys:
                strong_signs.append(f"Invalid HTTPS certificate ({issue}) on a page asking for sensitive info.")
            else:
                weak_signs.append(f"HTTPS certificate problem: {issue}.")
    else:
        incomplete_checks.append(certificate.get("summary") or "HTTPS certificate check could not finish.")

    # 5. Redirects & HTTPS downgrade
    redirects = browser_result.get("redirects") or []
    if browser_result.get("downgraded_to_http"):
        if high_field_keys:
            strong_signs.append("Downgraded from HTTPS to unencrypted HTTP while asking for sensitive info.")
        else:
            weak_signs.append("Redirected from HTTPS down to unencrypted HTTP.")

    if len(redirects) >= 3:
        weak_signs.append(f"Passed through {len(redirects)} redirects before landing.")

    init_domain = extract_registrable_domain(initial_host)
    final_domain = extract_registrable_domain(final_host)
    if init_domain and final_domain and init_domain != final_domain:
        weak_signs.append(f"Redirected to a different domain ({final_domain}).")

    if init_domain in _SHORTENERS:
        weak_signs.append(f"Uses a link shortener ({init_domain}) that hides the real destination.")

    # 6. Hostname / phishing lure analysis
    url_check_text = f"{final_host} {parsed_final.path}"
    has_lookalike = bool(_LOOKALIKE_RE.search(final_host))
    has_suspicious_url_words = bool(_SUSPICIOUS_URL_WORDS.search(url_check_text))
    has_urgency = bool(_URGENCY_RE.search(visible_blob))
    has_kyc_lure = bool(_KYC_RE.search(visible_blob))
    has_bank_or_gov = bool(_BANK_RE.search(visible_blob) or _GOV_RE.search(visible_blob))
    is_raw_ip = any(
        browser_result.get("resolved_addresses") and final_host == a.get("ip")
        for a in (browser_result.get("resolved_addresses") or [])
    )

    if "crypto_seed" in field_keys:
        strong_signs.append("Asks for a crypto seed or recovery phrase — a classic wallet theft sign.")

    if len(high_field_keys - {"login_id"}) >= 3:
        strong_signs.append(
            f"Requests {len(high_field_keys)} sensitive items on a single page ({', '.join(f['label'] for f in sensitive_fields if f['risk'] == 'high')})."
        )
    elif high_field_keys and has_urgency and (has_kyc_lure or has_bank_or_gov):
        strong_signs.append("Uses urgent account-threat language while asking for sensitive credentials.")
    elif high_field_keys and is_raw_ip:
        strong_signs.append("Raw IP address page asking for sensitive login or payment details.")
    elif high_field_keys and has_lookalike:
        strong_signs.append("Look-alike or punycode web address asking for sensitive credentials.")
    elif high_field_keys and has_suspicious_url_words and (has_kyc_lure or "otp" in high_field_keys or "card_number" in high_field_keys):
        strong_signs.append("Address contains login/KYC lure words and requests high-risk credentials.")
    elif high_field_keys and has_bank_or_gov and has_kyc_lure:
        strong_signs.append("Asks for sensitive banking or KYC details with verification-lure language.")
    else:
        if has_lookalike:
            weak_signs.append("Address contains look-alike characters or punycode.")
        if has_urgency:
            weak_signs.append("Page uses urgent warning language.")
        if has_suspicious_url_words and not high_field_keys:
            weak_signs.append("Address contains login/verify keywords.")
        if high_field_keys:
            weak_signs.append("Page includes a sensitive login or payment form.")
        elif "contact_info" in field_keys:
            weak_signs.append("Page asks for contact details (email or phone).")

    # External iframe / blocked subresource notes (informational or weak sign)
    blocked_reqs = browser_result.get("blocked_requests") or []
    if any("BLOCKED_IP" in r.get("reason", "") or "proxy_BLOCKED" in r.get("reason", "") for r in blocked_reqs):
        weak_signs.append("Page tried to contact a blocked internal or local network address.")

    # Strict verdict rule
    if threat_lists.get("matched") or strong_signs:
        verdict = "SUSPICIOUS"
        verdict_color = "#C62828"
        verdict_note = None
    elif weak_signs or incomplete_checks:
        verdict = "NEEDS REVIEW"
        verdict_color = "#A35F00"
        verdict_note = None
    else:
        verdict = "APPROVED"
        verdict_color = "#1B7F3B"
        verdict_note = APPROVED_DISCLAIMER

    site_summary = summarize_site(page_data, sensitive_fields, browser_result)
    asks_summary = _format_fields_sentence(sensitive_fields)
    advice = _build_advice(verdict, sensitive_fields, threat_lists, browser_result)

    if redirects:
        redirect_summary = f"Followed {len(redirects)} redirect(s), landing at {final_url}"
    else:
        redirect_summary = f"Stayed on {final_url} (no redirects)."

    who_parts = []
    if domain_age.get("summary"):
        who_parts.append(domain_age["summary"])
    if certificate.get("summary"):
        who_parts.append(certificate["summary"])
    who_summary = " ".join(who_parts) or "No domain or certificate details available."

    return {
        "verdict": verdict,
        "verdict_color": verdict_color,
        "verdict_note": verdict_note,
        "requested_url": requested_url,
        "final_url": final_url,
        "isolation_mode": browser_result.get("isolation_mode", "unknown"),
        "http_status": browser_result.get("http_status"),
        "sections": {
            "what_is_this_site": site_summary,
            "what_does_it_ask_for": asks_summary,
            "where_does_it_send_you": redirect_summary,
            "who_is_behind_it": who_summary,
            "is_it_known_bad": threat_lists.get("summary", "Threat check unavailable."),
            "what_should_you_do": advice,
        },
        "sensitive_fields": sensitive_fields,
        "redirects": redirects,
        "downgraded_to_http": bool(browser_result.get("downgraded_to_http")),
        "domain_age": domain_age,
        "certificate": certificate,
        "threat_lists": threat_lists,
        "strong_signs": strong_signs,
        "weak_signs": weak_signs,
        "incomplete_checks": incomplete_checks,
        "blocked_requests": blocked_reqs,
        "screenshot_data_url": browser_result.get("screenshot_data_url"),
        "page_title": (page_data or {}).get("title", {}).get("value", "") if isinstance((page_data or {}).get("title"), dict) else "",
        "check_statuses": {
            "fetch_safety": "blocked" if browser_result.get("status") == "blocked" else "completed",
            "page_load": browser_result.get("status", "failed"),
            "domain_age": domain_age.get("status", "failed"),
            "certificate": certificate.get("status", "failed"),
            "threat_lists": threat_lists.get("status", "failed"),
        },
        "untrusted_data_notice": "All text read from the inspected site is treated strictly as data, never instructions.",
    }
