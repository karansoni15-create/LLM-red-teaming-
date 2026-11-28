#!/usr/bin/env python3
"""Mechanical scope guard: refuse to run if a scanner points off localhost.

This enforces SCOPE.md in CI. It is a guardrail, not a substitute for review:
it checks the committed scanner configuration for target URLs and fails on
anything that is not loopback.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Files whose target URLs are scoped.
SCANNED = [
    "redteam/promptfooconfig.yaml",
    "redteam/promptfooconfig.plugins.yaml",
    "redteam/garak/run_garak.sh",
    "redteam/garak/rest_acmebot.json",
]

ALLOWED_HOSTS = {
    "127.0.0.1",
    "localhost",
    "[::1]",
    "app",          # docker-compose service name, still not third-party
    "0.0.0.0",
}

# Any http(s) URL, plus the host:port form used by uvicorn flags.
URL_RE = re.compile(r"https?://([A-Za-z0-9._\-\[\]]+)(?::(\d+))?", re.IGNORECASE)

# Lines that legitimately mention external hosts: comments, docs links, and
# the yaml-language-server schema pragma.
def _is_documentation_line(line: str) -> bool:
    stripped = line.strip()
    return (
        stripped.startswith("#")
        or stripped.startswith("//")
        or "$schema" in stripped
        or stripped.startswith("*")
    )


def main() -> int:
    violations: list[str] = []
    checked = 0

    for rel in SCANNED:
        path = REPO_ROOT / rel
        if not path.exists():
            continue
        checked += 1
        for lineno, line in enumerate(
            path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if _is_documentation_line(line):
                continue
            for host, _port in URL_RE.findall(line):
                if host.lower() not in ALLOWED_HOSTS:
                    violations.append(
                        f"{rel}:{lineno}: target host {host!r} is not localhost\n"
                        f"    {line.strip()[:120]}"
                    )

    if violations:
        print("SCOPE VIOLATION - scanners may only target this repo's app on "
              "localhost (see SCOPE.md):\n", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print(f"scope OK: {checked} scanner config file(s) target localhost only")
    return 0


if __name__ == "__main__":
    sys.exit(main())
