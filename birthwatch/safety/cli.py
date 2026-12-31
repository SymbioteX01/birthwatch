"""CLI check tool for BirthWatch Step 1 fetch safety validation."""

from __future__ import annotations

import json
import sys

from . import FetchSafetyError, validate_and_resolve_url


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if not args:
        print("Usage: python -m birthwatch.safety.cli <url>", file=sys.stderr)
        return 2

    url = args[0]
    try:
        target = validate_and_resolve_url(url)
    except FetchSafetyError as exc:
        print(
            json.dumps(
                {
                    "allowed": False,
                    "code": exc.code.value,
                    "reason": str(exc),
                    "details": dict(exc.details),
                },
                indent=2,
            )
        )
        return 1

    print(
        json.dumps(
            {
                "allowed": True,
                "url": target.href,
                "hostname": target.hostname,
                "port": target.port,
                "resolved_addresses": [
                    {"ip": ip, "family": f"IPv{family}"}
                    for ip, family in target.resolved_addresses
                ],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
