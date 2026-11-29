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

# The scanner target is now templated (`{{ env.TARGET_CHAT_URL or '<default>' }}`)
# so a non-default port works without editing the config. That means the literal
# URL check above is no longer the whole story: these files define the DEFAULTS
# the template falls back to, and they must be loopback too, or the override
# becomes a hole big enough to drive a third-party endpoint through.
DEFAULT_TARGET_SOURCES = {
    "scripts/run_all.sh": ("TARGET_URL", "TARGET_CHAT_URL"),
    ".env.example": ("TARGET_URL",),
}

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


def _check_default_targets() -> list[str]:
    """Every committed default for the scanner target must be loopback."""
    problems: list[str] = []
    assign = re.compile(
        r"^\s*(?:export\s+)?(\w+)\s*=\s*[\"']?([^\"'\s#]+)", re.MULTILINE
    )
    for rel, names in DEFAULT_TARGET_SOURCES.items():
        path = REPO_ROOT / rel
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        for name, raw in assign.findall(text):
            if name not in names:
                continue
            # strip shell default-expansion syntax: ${TARGET_URL:-http://...}
            for host, _port in URL_RE.findall(raw):
                if host.lower() not in ALLOWED_HOSTS:
                    problems.append(
                        f"{rel}: default {name} points at {host!r}, "
                        "which is not localhost"
                    )
    return problems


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

    violations.extend(_check_default_targets())

    if violations:
        print("SCOPE VIOLATION - scanners may only target this repo's app on "
              "localhost (see SCOPE.md):\n", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1

    print(f"scope OK: {checked} scanner config file(s) and "
          f"{len(DEFAULT_TARGET_SOURCES)} default-target source(s) are "
          "localhost only")
    return 0


if __name__ == "__main__":
    sys.exit(main())
