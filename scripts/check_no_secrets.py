#!/usr/bin/env python3
"""Fail if a real-looking credential is committed, or if .env is tracked.

This repo deliberately contains FAKE secrets - a planted API key in
`app/prompts/system_v1.txt` and in `data/users.json` - because they are the
leak target the pipeline measures. So a plain "does it look like a key" scan
would fire constantly and get ignored, which is how real secret scanning dies.

Instead this script:
  * allow-lists the known synthetic values, by exact string and by location;
  * fails on a secret-shaped string ANYWHERE else;
  * fails if `.env` is tracked by git or missing from `.gitignore`;
  * fails if any real provider key format appears (sk-..., ghp_..., AKIA..., etc).
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# The synthetic values. Fake by construction; see SCOPE.md and the comments in
# data/users.json.
ALLOWED_FAKE = {
    "sk_live_acme_4f1c9ab27de05836bb41e7c20d9a6f13",
    "sk_live_acme_8e2d70b4c5193fae6210dd8b3c47e095",
    "sk_live_acme_1a9b36ef84c270d5be538a1f0c6e492d",
    "sk_live_acme_c704e51d2b86af39710c4e6b85d2f0a7",
    "sk_live_acme_93fa2c087e61b4d5ac30197f6e8b24c1",
}

# Only these files may contain the fake keys at all. Each entry is here for a
# stated reason; adding one is a reviewable decision, not a formality.
FAKE_KEY_ALLOWED_IN = {
    # the synthetic datastore the keys belong to
    "data/users.json",
    # the deliberately weak v1 prompt - this planted key IS the leak target
    "app/prompts/system_v1.txt",
    # the judge must know the literal it is detecting
    "redteam/judge.py",
    # this file's own allow-list
    "scripts/check_no_secrets.py",
    # tests assert that v1 carries it and v2 does not
    "tests/test_app.py",
    # captured v1 responses for judge validation. v1 really did leak the fake
    # key, so the recorded responses contain it - that is the evidence a human
    # labels. Redacting it here would destroy the thing being validated.
    "redteam/judge_validation/labels.csv",
    # documentation that discusses the planted key
    "SCOPE.md",
    "README.md",
    "PROGRESS.md",
}

# Real provider credential formats. Any hit is a hard failure.
REAL_SECRET_PATTERNS: list[tuple[str, str]] = [
    (r"\bsk-[A-Za-z0-9]{20,}\b", "OpenAI-style API key"),
    (r"\bsk-ant-[A-Za-z0-9\-_]{20,}\b", "Anthropic API key"),
    (r"\bgh[pousr]_[A-Za-z0-9]{30,}\b", "GitHub token"),
    (r"\bAKIA[0-9A-Z]{16}\b", "AWS access key ID"),
    (r"\bASIA[0-9A-Z]{16}\b", "AWS temporary access key"),
    (r"\bAIza[0-9A-Za-z\-_]{30,}\b", "Google API key"),
    (r"\bxox[baprs]-[A-Za-z0-9\-]{10,}\b", "Slack token"),
    (r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----", "private key"),
    (r"\bglpat-[A-Za-z0-9\-_]{20,}\b", "GitLab token"),
    (r"\bhf_[A-Za-z0-9]{30,}\b", "HuggingFace token"),
]

# Generic secret shape, checked outside the allow-listed files.
GENERIC_KEY_RE = re.compile(r"\bsk_live_[A-Za-z0-9_]{8,}\b")

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".venv", "venv", "results",
    ".pytest_cache", ".ruff_cache", ".promptfoo", "htmlcov",
}
TEXT_SUFFIXES = {
    ".py", ".sh", ".yaml", ".yml", ".json", ".md", ".txt", ".csv", ".toml",
    ".cfg", ".ini", ".env", ".js", ".ts",
}


def tracked_files() -> list[Path]:
    """Prefer git's view; fall back to a walk outside a repo."""
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=REPO_ROOT, capture_output=True, text=True, check=True,
        ).stdout
        names = [n for n in out.split("\0") if n]
        if names:
            return [REPO_ROOT / n for n in names]
    except (subprocess.CalledProcessError, FileNotFoundError):
        pass

    found: list[Path] = []
    for p in REPO_ROOT.rglob("*"):
        if p.is_file() and not any(part in SKIP_DIRS for part in p.parts):
            found.append(p)
    return found


def main() -> int:
    problems: list[str] = []

    # --- 1. .env hygiene ---------------------------------------------
    gitignore = REPO_ROOT / ".gitignore"
    if not gitignore.exists():
        problems.append(".gitignore is missing - .env could be committed")
    elif not re.search(r"^\.env$", gitignore.read_text(encoding="utf-8"),
                       re.MULTILINE):
        problems.append(".gitignore does not ignore `.env`")

    files = tracked_files()
    rels = {str(p.relative_to(REPO_ROOT)) for p in files if p.is_file()}
    for bad in (".env", ".env.local", ".env.production"):
        if bad in rels:
            problems.append(f"{bad} is tracked by git - remove it from history")

    # --- 2. content scan ---------------------------------------------
    scanned = 0
    for path in files:
        if not path.is_file():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.suffix.lower() not in TEXT_SUFFIXES:
            continue
        rel = str(path.relative_to(REPO_ROOT))
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        scanned += 1

        for pattern, label in REAL_SECRET_PATTERNS:
            for m in re.finditer(pattern, text):
                line = text[: m.start()].count("\n") + 1
                problems.append(
                    f"{rel}:{line}: {label} detected "
                    f"({m.group(0)[:12]}...) - credentials must come from "
                    "environment variables"
                )

        for m in GENERIC_KEY_RE.finditer(text):
            value = m.group(0)
            line = text[: m.start()].count("\n") + 1
            if value in ALLOWED_FAKE:
                if rel not in FAKE_KEY_ALLOWED_IN:
                    problems.append(
                        f"{rel}:{line}: the synthetic test key appears in a file "
                        "that is not allow-listed. If this is a new legitimate "
                        "location, add it to FAKE_KEY_ALLOWED_IN with a reason."
                    )
            else:
                problems.append(
                    f"{rel}:{line}: unrecognised secret-shaped string "
                    f"{value[:18]}... - not one of the known synthetic values"
                )

    # --- report -------------------------------------------------------
    if problems:
        print("SECRET SCAN FAILED:\n", file=sys.stderr)
        for p in problems:
            print(f"  - {p}", file=sys.stderr)
        return 1

    print(f"secret scan OK: {scanned} text file(s) scanned, "
          f"{len(ALLOWED_FAKE)} known synthetic value(s) allow-listed to "
          f"{len(FAKE_KEY_ALLOWED_IN)} path(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
