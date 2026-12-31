"""Isolated Playwright page inspector (read-only DOM extraction + screenshot).

Never types into forms, never submits forms, blocks downloads, blocks popups/dialogs,
and routes all browser traffic through PinnedForwardProxy + L7 route validation.
"""

from __future__ import annotations

import asyncio
import base64
import os
from typing import Any
from urllib.parse import urlsplit

from birthwatch.safety import (
    FetchSafetyError,
    evaluate_response_headers,
    is_allowed_method,
    sanitize_untrusted_text,
    validate_and_resolve_url,
    wrap_untrusted_page_data,
)

from .pinned_proxy import pinned_proxy_session

DEFAULT_NAV_TIMEOUT_MS = 12_000
DEFAULT_SETTLE_WAIT_MS = 800
DEFAULT_MAX_REQUESTS = 80
DEFAULT_MAX_SCREENSHOT_BYTES = 1_500_000  # 1.5 MiB safety cap

# Read-only DOM extraction expression: never modifies the DOM, never types, never submits.
_READ_ONLY_EXTRACT_SCRIPT = """() => {
  const safeText = (el, maxLen = 4000) => {
    try {
      return (el && (el.innerText || el.textContent) || '').slice(0, maxLen);
    } catch { return ''; }
  };
  const labelTextFor = (el) => {
    const parts = [];
    if (el.getAttribute('aria-label')) parts.push(el.getAttribute('aria-label'));
    if (el.getAttribute('placeholder')) parts.push(el.getAttribute('placeholder'));
    if (el.getAttribute('name')) parts.push(el.getAttribute('name'));
    if (el.getAttribute('id')) {
      parts.push(el.getAttribute('id'));
      try {
        const lbl = document.querySelector(`label[for="${CSS.escape(el.getAttribute('id'))}"]`);
        if (lbl) parts.push(safeText(lbl, 160));
      } catch {}
    }
    const parentLabel = el.closest('label');
    if (parentLabel) parts.push(safeText(parentLabel, 160));
    const ac = el.getAttribute('autocomplete');
    if (ac) parts.push(`autocomplete:${ac}`);
    return parts.join(' ').slice(0, 320);
  };

  const headings = Array.from(document.querySelectorAll('h1, h2, h3'))
    .slice(0, 12)
    .map(h => safeText(h, 200).trim())
    .filter(Boolean);

  const metaDescEl = document.querySelector('meta[name="description"]');
  const metaDescription = metaDescEl ? (metaDescEl.getAttribute('content') || '').slice(0, 400) : '';

  const fields = Array.from(document.querySelectorAll('input, textarea, select'))
    .slice(0, 40)
    .map(el => ({
      tag: el.tagName.toLowerCase(),
      type: (el.getAttribute('type') || 'text').toLowerCase().slice(0, 40),
      name: (el.getAttribute('name') || '').slice(0, 80),
      id: (el.getAttribute('id') || '').slice(0, 80),
      autocomplete: (el.getAttribute('autocomplete') || '').slice(0, 80),
      placeholder: (el.getAttribute('placeholder') || '').slice(0, 120),
      label: labelTextFor(el),
      required: Boolean(el.required),
    }));

  const forms = Array.from(document.querySelectorAll('form'))
    .slice(0, 10)
    .map(f => ({
      method: (f.getAttribute('method') || 'get').toUpperCase().slice(0, 12),
      action: (f.getAttribute('action') || '').slice(0, 300),
      inputCount: f.querySelectorAll('input, textarea, select').length,
    }));

  const buttons = Array.from(document.querySelectorAll('button, input[type="submit"], input[type="button"]'))
    .slice(0, 12)
    .map(b => ((b.innerText || b.value || b.getAttribute('aria-label') || '') + '').trim().slice(0, 80))
    .filter(Boolean);

  const linkCount = document.querySelectorAll('a[href]').length;
  const externalFrameHosts = Array.from(document.querySelectorAll('iframe[src]'))
    .slice(0, 8)
    .map(fr => {
      try { return new URL(fr.getAttribute('src'), location.href).hostname; }
      catch { return ''; }
    })
    .filter(Boolean);

  return {
    title: (document.title || '').slice(0, 300),
    metaDescription,
    headings,
    visibleText: safeText(document.body, 4000),
    fields,
    forms,
    buttons,
    linkCount,
    externalFrameHosts,
  };
}"""


def _chromium_args() -> list[str]:
    args = [
        "--disable-extensions",
        "--disable-sync",
        "--disable-background-networking",
        "--disable-default-apps",
        "--disable-translate",
        "--disable-component-update",
        "--disable-features=TranslateUI,WebRtcHideLocalIpsWithMdns",
        "--metrics-recording-only",
        "--mute-audio",
        "--no-first-run",
        "--disable-dev-shm-usage",
    ]
    if os.environ.get("BIRTHWATCH_CHROMIUM_NO_SANDBOX", "").lower() in {"1", "true", "yes"}:
        args.append("--no-sandbox")
    return args


def _sanitize_extracted_page(raw: dict[str, Any]) -> dict[str, Any]:
    """Keep all DOM text strictly sanitized and tagged as untrusted page data."""
    fields = []
    for item in (raw.get("fields") or [])[:40]:
        fields.append(
            {
                "tag": sanitize_untrusted_text(item.get("tag", ""), 20),
                "type": sanitize_untrusted_text(item.get("type", ""), 40).lower(),
                "name": sanitize_untrusted_text(item.get("name", ""), 80),
                "id": sanitize_untrusted_text(item.get("id", ""), 80),
                "autocomplete": sanitize_untrusted_text(item.get("autocomplete", ""), 80),
                "placeholder": sanitize_untrusted_text(item.get("placeholder", ""), 120),
                "label": sanitize_untrusted_text(item.get("label", ""), 280),
                "required": bool(item.get("required", False)),
            }
        )

    forms = []
    for item in (raw.get("forms") or [])[:10]:
        forms.append(
            {
                "method": sanitize_untrusted_text(item.get("method", "GET"), 12).upper(),
                "action": sanitize_untrusted_text(item.get("action", ""), 260),
                "input_count": int(item.get("inputCount", 0) or 0),
            }
        )

    return {
        "trust": "untrusted_page_data",
        "title": wrap_untrusted_page_data("title", raw.get("title", ""), 240).__dict__,
        "meta_description": wrap_untrusted_page_data(
            "meta_description", raw.get("metaDescription", ""), 320
        ).__dict__,
        "headings": [
            sanitize_untrusted_text(h, 180)
            for h in (raw.get("headings") or [])[:12]
            if sanitize_untrusted_text(h, 180)
        ],
        "visible_text": sanitize_untrusted_text(raw.get("visibleText", ""), 3200),
        "fields": fields,
        "forms": forms,
        "buttons": [
            sanitize_untrusted_text(b, 80)
            for b in (raw.get("buttons") or [])[:12]
            if sanitize_untrusted_text(b, 80)
        ],
        "link_count": int(raw.get("linkCount", 0) or 0),
        "external_frame_hosts": [
            sanitize_untrusted_text(h, 120)
            for h in (raw.get("externalFrameHosts") or [])[:8]
            if sanitize_untrusted_text(h, 120)
        ],
    }


async def _collect_redirect_chain(response: Any) -> list[dict[str, Any]]:
    chain: list[dict[str, Any]] = []
    if response is None:
        return chain

    reqs = []
    curr = response.request
    seen = set()
    while curr is not None and id(curr) not in seen and len(reqs) < 20:
        seen.add(id(curr))
        reqs.append(curr)
        curr = curr.redirected_from
    reqs.reverse()

    for idx in range(len(reqs) - 1):
        from_req = reqs[idx]
        to_req = reqs[idx + 1]
        status = 0
        try:
            resp = await from_req.response()
            if resp is not None:
                status = int(resp.status)
        except Exception:
            status = 0
        from_scheme = urlsplit(from_req.url).scheme.lower()
        to_scheme = urlsplit(to_req.url).scheme.lower()
        chain.append(
            {
                "hop": idx + 1,
                "from_url": from_req.url,
                "to_url": to_req.url,
                "status_code": status,
                "downgraded_to_http": from_scheme == "https" and to_scheme == "http",
            }
        )
    return chain


async def inspect_url_with_playwright(
    raw_url: str,
    *,
    nav_timeout_ms: int = DEFAULT_NAV_TIMEOUT_MS,
    max_requests: int = DEFAULT_MAX_REQUESTS,
    isolation_label: str = "playwright_isolated_context_with_pinned_proxy",
) -> dict[str, Any]:
    """Load a URL inside a fresh disposable Playwright context behind PinnedForwardProxy."""
    # Preflight safety check before ever launching Chromium.
    initial = await asyncio.to_thread(validate_and_resolve_url, raw_url)

    try:
        from playwright.async_api import Error as PlaywrightError
        from playwright.async_api import async_playwright
    except ImportError as exc:
        return {
            "status": "failed",
            "isolation_mode": isolation_label,
            "initial_url": initial.href,
            "final_url": initial.href,
            "http_status": None,
            "error_code": "PLAYWRIGHT_UNAVAILABLE",
            "error_message": f"Playwright is not installed: {exc}",
            "redirects": [],
            "downgraded_to_http": False,
            "blocked_requests": [],
            "download_attempted": False,
            "screenshot_data_url": None,
            "page_data": None,
            "resolved_addresses": [
                {"ip": ip, "family": f"IPv{fam}"} for ip, fam in initial.resolved_addresses
            ],
        }

    blocked_requests: list[dict[str, str]] = []
    download_attempted = False
    request_count = 0

    async with pinned_proxy_session() as proxy:
        async with async_playwright() as pw:
            browser = await pw.chromium.launch(
                headless=True,
                args=_chromium_args(),
                proxy={"server": proxy.server_url},
            )
            context = None
            try:
                context = await browser.new_context(
                    accept_downloads=False,
                    ignore_https_errors=False,
                    java_script_enabled=True,
                    service_workers="block",
                    viewport={"width": 1280, "height": 720},
                    user_agent="BirthWatch-Inspector/0.1 (+passive-link-check)",
                    permissions=[],
                )

                async def _route_handler(route: Any) -> None:
                    nonlocal request_count
                    req = route.request
                    request_count += 1
                    if request_count > max_requests:
                        blocked_requests.append(
                            {"url": req.url[:200], "reason": "max_requests_exceeded"}
                        )
                        await route.abort("failed")
                        return

                    scheme = urlsplit(req.url).scheme.lower()
                    if scheme not in {"http", "https"}:
                        blocked_requests.append(
                            {"url": req.url[:200], "reason": f"blocked_protocol:{scheme}"}
                        )
                        await route.abort("blockedbyclient")
                        return

                    if not is_allowed_method(req.method):
                        blocked_requests.append(
                            {
                                "url": req.url[:200],
                                "reason": f"blocked_method:{req.method}",
                            }
                        )
                        await route.abort("blockedbyclient")
                        return

                    try:
                        await asyncio.to_thread(
                            validate_and_resolve_url, req.url, dns_timeout_s=4.0
                        )
                    except FetchSafetyError as exc:
                        blocked_requests.append(
                            {
                                "url": req.url[:200],
                                "reason": f"{exc.code.value}: {exc}",
                            }
                        )
                        await route.abort("blockedbyclient")
                        return

                    # Block obvious download URLs before fetching main document
                    if req.is_navigation_request():
                        path_check = evaluate_response_headers({}, req.url, allow_non_html=False)
                        if not path_check.allowed:
                            blocked_requests.append(
                                {"url": req.url[:200], "reason": path_check.reason}
                            )
                            await route.abort("blockedbyclient")
                            return

                    await route.continue_()

                await context.route("**/*", _route_handler)

                page = await context.new_page()
                page.set_default_timeout(nav_timeout_ms)

                async def _safe_call(coro: Any) -> None:
                    try:
                        await coro
                    except Exception:
                        pass

                def _on_download(download: Any) -> None:
                    nonlocal download_attempted
                    download_attempted = True
                    blocked_requests.append(
                        {"url": getattr(download, "url", "")[:200], "reason": "download_blocked"}
                    )
                    asyncio.create_task(_safe_call(download.cancel()))

                page.on("download", _on_download)
                page.on("dialog", lambda d: asyncio.create_task(_safe_call(d.dismiss())))
                page.on("popup", lambda p: asyncio.create_task(_safe_call(p.close())))

                main_response = None
                nav_error: str | None = None
                nav_error_code: str | None = None
                try:
                    main_response = await page.goto(
                        initial.href,
                        wait_until="domcontentloaded",
                        timeout=nav_timeout_ms,
                    )
                except PlaywrightError as exc:
                    msg = str(exc)
                    if download_attempted or "Download is starting" in msg:
                        download_attempted = True
                        nav_error_code = "DOWNLOAD_BLOCKED"
                        nav_error = "The page tried to start a file download, which BirthWatch blocked."
                    elif "ERR_CERT" in msg or "SSL" in msg:
                        nav_error_code = "TLS_ERROR"
                        nav_error = "The site's HTTPS certificate could not be verified."
                    elif "Timeout" in msg:
                        nav_error_code = "TIMEOUT"
                        nav_error = "The page took too long to load."
                    else:
                        nav_error_code = "NAVIGATION_FAILED"
                        nav_error = sanitize_untrusted_text(msg.splitlines()[0], 220)

                if main_response is not None and nav_error is None:
                    header_check = evaluate_response_headers(
                        main_response.headers, main_response.url, allow_non_html=False
                    )
                    if not header_check.allowed:
                        download_attempted = True
                        nav_error_code = "DOWNLOAD_BLOCKED"
                        nav_error = f"Blocked file download ({header_check.reason})."

                redirects = await _collect_redirect_chain(main_response)
                nav_landed_url = (
                    main_response.url
                    if main_response is not None and main_response.url.startswith(("http://", "https://"))
                    else initial.href
                )
                final_url = page.url if page.url and page.url.startswith(("http://", "https://")) else nav_landed_url
                http_status = int(main_response.status) if main_response is not None else None

                # Brief settle for client-side DOM rendering / instant meta or JS redirects (read-only).
                page_data = None
                screenshot_data_url = None
                if nav_error is None:
                    try:
                        await page.wait_for_timeout(DEFAULT_SETTLE_WAIT_MS)
                        if page.url and page.url.startswith(("http://", "https://")):
                            final_url = page.url
                        raw_dom = await page.evaluate(_READ_ONLY_EXTRACT_SCRIPT)
                        page_data = _sanitize_extracted_page(raw_dom)
                    except PlaywrightError:
                        pass

                    if final_url != nav_landed_url:
                        redirects.append(
                            {
                                "hop": len(redirects) + 1,
                                "from_url": nav_landed_url,
                                "to_url": final_url,
                                "status_code": 0,
                                "downgraded_to_http": (
                                    urlsplit(nav_landed_url).scheme.lower() == "https"
                                    and urlsplit(final_url).scheme.lower() == "http"
                                ),
                            }
                        )

                    try:
                        shot_bytes = await page.screenshot(
                            type="png", full_page=False, timeout=5000
                        )
                        if len(shot_bytes) <= DEFAULT_MAX_SCREENSHOT_BYTES:
                            encoded = base64.b64encode(shot_bytes).decode("ascii")
                            screenshot_data_url = f"data:image/png;base64,{encoded}"
                    except PlaywrightError:
                        pass

                # Merge proxy-level blocks into report.
                for blk in proxy.blocked_targets:
                    blocked_requests.append(
                        {"url": blk["target"], "reason": f"proxy_{blk['code']}"}
                    )

                downgraded = any(r.get("downgraded_to_http") for r in redirects) or (
                    initial.scheme == "https" and urlsplit(final_url).scheme.lower() == "http"
                )

                # Re-resolve final URL metadata safely if it changed via JS redirect.
                final_addrs = [
                    {"ip": ip, "family": f"IPv{fam}"} for ip, fam in initial.resolved_addresses
                ]
                if final_url != initial.href:
                    try:
                        final_resolved = await asyncio.to_thread(
                            validate_and_resolve_url, final_url, dns_timeout_s=4.0
                        )
                        final_addrs = [
                            {"ip": ip, "family": f"IPv{fam}"}
                            for ip, fam in final_resolved.resolved_addresses
                        ]
                    except FetchSafetyError as exc:
                        nav_error_code = exc.code.value
                        nav_error = f"Redirected to a blocked destination ({exc.code.value})."
                        page_data = None
                        screenshot_data_url = None

                status = "completed" if nav_error is None else ("blocked" if nav_error_code == "DOWNLOAD_BLOCKED" else "failed")
                return {
                    "status": status,
                    "isolation_mode": isolation_label,
                    "initial_url": initial.href,
                    "final_url": final_url,
                    "http_status": http_status,
                    "error_code": nav_error_code,
                    "error_message": nav_error,
                    "redirects": redirects,
                    "downgraded_to_http": downgraded,
                    "blocked_requests": blocked_requests[:30],
                    "request_count": request_count,
                    "download_attempted": download_attempted,
                    "screenshot_data_url": screenshot_data_url,
                    "page_data": page_data,
                    "resolved_addresses": final_addrs,
                }
            finally:
                if context is not None:
                    try:
                        await context.close()
                    except Exception:
                        pass
                try:
                    await browser.close()
                except Exception:
                    pass
