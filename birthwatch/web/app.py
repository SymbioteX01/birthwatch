"""FastAPI entrypoint for BirthWatch (local, Docker container, and Vercel deployment)."""

from __future__ import annotations

import asyncio
import os
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from pydantic import BaseModel, Field

from birthwatch.inspector.container_runner import get_active_isolation_mode
from birthwatch.report.pipeline import inspect_link
from birthwatch.safety import SAFETY_POLICY

from .templates import (
    render_clean_library_demo_html,
    render_fake_bank_demo_html,
    render_readme_html,
    render_stamp_desk_html,
)

ROOT_DIR = Path(__file__).resolve().parents[2]
README_PATH = ROOT_DIR / "README.md"

_INSPECT_SEMAPHORE = asyncio.Semaphore(int(os.environ.get("BIRTHWATCH_MAX_CONCURRENT", "2")))

app = FastAPI(
    title="BirthWatch",
    description="Plain-language safe link inspector with isolated Playwright inspection",
    version="0.1.0",
)


class InspectRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=SAFETY_POLICY.max_url_length)


@app.middleware("http")
async def add_security_headers(request: Request, call_next: Any):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; "
        "img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
        "font-src 'self' https://fonts.gstatic.com; "
        "script-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; "
        "frame-ancestors 'none'; "
        "base-uri 'none';"
    )
    return response


def _public_base_url(request: Request) -> str:
    env_base = os.environ.get("BIRTHWATCH_PUBLIC_URL", "").strip()
    if env_base:
        return env_base.rstrip("/")
    proto = request.headers.get("x-forwarded-proto") or request.url.scheme or "https"
    host = request.headers.get("x-forwarded-host") or request.headers.get("host") or "example.com"
    return f"{proto}://{host}".rstrip("/")


@app.get("/", response_class=HTMLResponse)
async def home(request: Request) -> HTMLResponse:
    return HTMLResponse(render_stamp_desk_html(_public_base_url(request)))


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {
        "status": "ok",
        "isolation_mode": get_active_isolation_mode(),
        "threat_lists_configured": {
            "google_safe_browsing": bool(os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()),
            "urlhaus": bool(os.environ.get("URLHAUS_AUTH_KEY", "").strip()),
        },
        "policy": {
            "allowed_protocols": list(SAFETY_POLICY.allowed_protocols),
            "allow_downloads": SAFETY_POLICY.allow_downloads,
            "allow_form_submission": SAFETY_POLICY.allow_form_submission,
            "max_redirects": SAFETY_POLICY.max_redirects,
            "max_response_bytes": SAFETY_POLICY.max_response_bytes,
        },
    }


_FAVICON_SVG = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">'
    '<rect width="64" height="64" rx="16" fill="#14A39A"/>'
    '<circle cx="27" cy="27" r="15" fill="#9BE7FF" stroke="#1C1E4A" stroke-width="5"/>'
    '<line x1="38" y1="38" x2="53" y2="53" stroke="#1C1E4A" stroke-width="7" stroke-linecap="round"/>'
    '</svg>'
)


@app.get("/favicon.ico", include_in_schema=False)
async def favicon() -> Response:
    return Response(content=_FAVICON_SVG, media_type="image/svg+xml")


@app.post("/api/inspect")
async def inspect_endpoint(payload: InspectRequest):
    url = payload.url.strip()
    if not url:
        raise HTTPException(status_code=400, detail="Please enter a URL to inspect.")
    async with _INSPECT_SEMAPHORE:
        try:
            return await inspect_link(url)
        except Exception as exc:
            return JSONResponse(
                status_code=500,
                content={
                    "detail": f"Inspector hit an unexpected error ({type(exc).__name__}). Please try again."
                },
            )


@app.get("/demo/fake-bank-kyc-verify", response_class=HTMLResponse)
async def demo_fake_bank() -> HTMLResponse:
    return HTMLResponse(render_fake_bank_demo_html())


@app.get("/demo/public-library-info", response_class=HTMLResponse)
async def demo_clean_library() -> HTMLResponse:
    return HTMLResponse(render_clean_library_demo_html())


def _load_readme() -> str:
    if README_PATH.exists():
        return README_PATH.read_text(encoding="utf-8")
    return "# BirthWatch\n\nREADME.md not found."


@app.get("/readme", response_class=HTMLResponse)
async def readme_page() -> HTMLResponse:
    return HTMLResponse(render_readme_html(_load_readme()))


@app.get("/README.md", response_class=PlainTextResponse)
async def readme_raw() -> PlainTextResponse:
    return PlainTextResponse(_load_readme())


@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots_txt() -> PlainTextResponse:
    return PlainTextResponse("User-agent: *\nDisallow: /demo/\n")
