"""Disposable per-URL worker CLI invoked inside Dockerfile.worker.

Reads {"url": "..."} from stdin, runs a single isolated Playwright inspection,
prints JSON result to stdout, and exits immediately.
"""

from __future__ import annotations

import asyncio
import json
import sys

from birthwatch.safety import FetchSafetyError

from .browser_inspector import inspect_url_with_playwright


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read() or "{}")
    except json.JSONDecodeError:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "error_code": "INVALID_REQUEST",
                    "error_message": "Worker received invalid JSON input.",
                }
            )
        )
        return 1

    url = str(payload.get("url", "")).strip()
    if not url:
        print(
            json.dumps(
                {
                    "status": "failed",
                    "error_code": "INVALID_URL",
                    "error_message": "Missing URL.",
                }
            )
        )
        return 1

    try:
        result = asyncio.run(
            inspect_url_with_playwright(
                url, isolation_label="disposable_docker_container"
            )
        )
    except FetchSafetyError as exc:
        result = {
            "status": "blocked",
            "isolation_mode": "disposable_docker_container",
            "initial_url": url,
            "final_url": url,
            "http_status": None,
            "error_code": exc.code.value,
            "error_message": str(exc),
            "redirects": [],
            "downgraded_to_http": False,
            "blocked_requests": [],
            "download_attempted": False,
            "screenshot_data_url": None,
            "page_data": None,
            "resolved_addresses": [],
        }

    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
