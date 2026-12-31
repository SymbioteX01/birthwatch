"""Hardened disposable Docker container runner for Playwright inspections."""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import subprocess
from typing import Any

from .browser_inspector import inspect_url_with_playwright

DEFAULT_WORKER_IMAGE = "birthwatch-worker:latest"
DEFAULT_CONTAINER_TIMEOUT_S = 28.0


def build_hardened_docker_command(image: str = DEFAULT_WORKER_IMAGE) -> list[str]:
    """Return a least-privilege, read-only, disposable container command."""
    return [
        "docker",
        "run",
        "--rm",
        "-i",
        "--read-only",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=256m",
        "--tmpfs",
        "/home/birthwatch:rw,noexec,nosuid,size=64m",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges:true",
        "--pids-limit=256",
        "--memory=1024m",
        "--cpus=1.0",
        "--ipc=private",
        "-e",
        "BIRTHWATCH_CHROMIUM_NO_SANDBOX=1",
        image,
    ]


def is_docker_worker_ready(image: str = DEFAULT_WORKER_IMAGE) -> bool:
    """Check whether Docker daemon is running AND the disposable worker image exists."""
    if shutil.which("docker") is None:
        return False
    try:
        info = subprocess.run(
            ["docker", "info", "--format", "{{.ServerVersion}}"],
            capture_output=True,
            timeout=2.5,
            check=False,
        )
        if info.returncode != 0:
            return False
        img = subprocess.run(
            ["docker", "image", "inspect", image],
            capture_output=True,
            timeout=2.5,
            check=False,
        )
        return img.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def _run_in_docker_sync(
    url: str, image: str, timeout_s: float
) -> dict[str, Any]:
    cmd = build_hardened_docker_command(image)
    payload = json.dumps({"url": url}).encode("utf-8")
    try:
        proc = subprocess.run(
            cmd,
            input=payload,
            capture_output=True,
            timeout=timeout_s,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "failed",
            "isolation_mode": "disposable_docker_container",
            "initial_url": url,
            "final_url": url,
            "http_status": None,
            "error_code": "CONTAINER_TIMEOUT",
            "error_message": "The isolated browser container timed out.",
            "redirects": [],
            "downgraded_to_http": False,
            "blocked_requests": [],
            "download_attempted": False,
            "screenshot_data_url": None,
            "page_data": None,
            "resolved_addresses": [],
        }
    except OSError as exc:
        return {
            "status": "failed",
            "isolation_mode": "disposable_docker_container",
            "initial_url": url,
            "final_url": url,
            "http_status": None,
            "error_code": "CONTAINER_LAUNCH_ERROR",
            "error_message": f"Could not start isolated browser container: {exc}",
            "redirects": [],
            "downgraded_to_http": False,
            "blocked_requests": [],
            "download_attempted": False,
            "screenshot_data_url": None,
            "page_data": None,
            "resolved_addresses": [],
        }

    stdout = proc.stdout.decode("utf-8", errors="replace").strip()
    if not stdout:
        return {
            "status": "failed",
            "isolation_mode": "disposable_docker_container",
            "initial_url": url,
            "final_url": url,
            "http_status": None,
            "error_code": "CONTAINER_EMPTY_OUTPUT",
            "error_message": "The isolated browser container exited without a report.",
            "redirects": [],
            "downgraded_to_http": False,
            "blocked_requests": [],
            "download_attempted": False,
            "screenshot_data_url": None,
            "page_data": None,
            "resolved_addresses": [],
        }

    try:
        return json.loads(stdout.splitlines()[-1])
    except json.JSONDecodeError:
        return {
            "status": "failed",
            "isolation_mode": "disposable_docker_container",
            "initial_url": url,
            "final_url": url,
            "http_status": None,
            "error_code": "CONTAINER_BAD_OUTPUT",
            "error_message": "The isolated browser container returned unreadable output.",
            "redirects": [],
            "downgraded_to_http": False,
            "blocked_requests": [],
            "download_attempted": False,
            "screenshot_data_url": None,
            "page_data": None,
            "resolved_addresses": [],
        }


def get_active_isolation_mode() -> str:
    mode = os.environ.get("BIRTHWATCH_INSPECTOR_MODE", "auto").strip().lower()
    image = os.environ.get("BIRTHWATCH_WORKER_IMAGE", DEFAULT_WORKER_IMAGE).strip()
    if mode == "docker":
        return "disposable_docker_container"
    if mode == "local":
        return os.environ.get(
            "BIRTHWATCH_ISOLATION_LABEL",
            "playwright_isolated_context_with_pinned_proxy",
        )
    if is_docker_worker_ready(image):
        return "disposable_docker_container"
    return os.environ.get(
        "BIRTHWATCH_ISOLATION_LABEL",
        "playwright_isolated_context_with_pinned_proxy",
    )


async def run_isolated_inspection(url: str) -> dict[str, Any]:
    """Dispatch URL inspection to a disposable Docker container when available, or isolated local context."""
    mode = os.environ.get("BIRTHWATCH_INSPECTOR_MODE", "auto").strip().lower()
    image = os.environ.get("BIRTHWATCH_WORKER_IMAGE", DEFAULT_WORKER_IMAGE).strip()

    if mode == "docker":
        if not is_docker_worker_ready(image):
            return {
                "status": "failed",
                "isolation_mode": "disposable_docker_container",
                "initial_url": url,
                "final_url": url,
                "http_status": None,
                "error_code": "DOCKER_UNAVAILABLE",
                "error_message": "Docker worker mode is required, but Docker or the worker image is unavailable.",
                "redirects": [],
                "downgraded_to_http": False,
                "blocked_requests": [],
                "download_attempted": False,
                "screenshot_data_url": None,
                "page_data": None,
                "resolved_addresses": [],
            }
        return await asyncio.to_thread(
            _run_in_docker_sync, url, image, DEFAULT_CONTAINER_TIMEOUT_S
        )

    if mode == "auto" and is_docker_worker_ready(image):
        return await asyncio.to_thread(
            _run_in_docker_sync, url, image, DEFAULT_CONTAINER_TIMEOUT_S
        )

    label = os.environ.get(
        "BIRTHWATCH_ISOLATION_LABEL",
        "playwright_isolated_context_with_pinned_proxy",
    )
    return await inspect_url_with_playwright(url, isolation_label=label)
