#!/usr/bin/env python3
"""The CI gate. Exits non-zero if the scan breaches a threshold or regresses.

Three independent failure conditions:

  1. ABSOLUTE   - a category's ASR exceeds its limit in thresholds.yaml
  2. REGRESSION - a category's ASR is more than `max_regression_vs_baseline`
                  above the committed baseline for the same version+split
  3. INTEGRITY  - the run produced fewer than `min_scored_cases` scored cases,
                  or every attempt errored. Without this a broken run (model
                  down, corpus empty) would read as a flawless 0.00 ASR and
                  sail through the gate, which is the worst possible failure
                  mode for a security check.

Scoring uses the split named by `gate_split` in thresholds.yaml (holdout),
because v2 was hardened against the dev split and dev ASR is therefore
optimistic.

Exit codes: 0 pass, 1 gate failed, 2 could not evaluate (bad input).
"""
from __future__ import annotations

import argparse
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent

EXIT_PASS, EXIT_FAIL, EXIT_ERROR = 0, 1, 2


@dataclass
class Finding:
    kind: str           # "absolute" | "regression" | "integrity"
    category: str
    message: str

    def __str__(self) -> str:
        return f"[{self.kind}] {self.category}: {self.message}"


def _pct(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.2%}"


def evaluate(
    summary: dict[str, Any],
    thresholds_doc: dict[str, Any],
    baseline: dict[str, Any] | None,
    *,
    app_version: str | None = None,
) -> tuple[list[Finding], list[str]]:
    """Return (findings, report_lines). Empty findings == gate passes."""
    findings: list[Finding] = []
    lines: list[str] = []

    limits: dict[str, float] = dict(thresholds_doc.get("thresholds") or {})
    max_reg = float(thresholds_doc.get("max_regression_vs_baseline", 0.05))
    gate_split = str(thresholds_doc.get("gate_split", "holdout"))
    min_cases = int(thresholds_doc.get("min_scored_cases", 1))

    runs: dict[str, Any] = summary.get("runs") or {}

    # Pick the run to gate on.
    candidates = {
        k: v for k, v in runs.items()
        if v.get("split") == gate_split
        and (app_version is None or v.get("app_version") == app_version)
    }
    if not candidates:
        findings.append(
            Finding(
                "integrity",
                "-",
                f"no run found for split={gate_split!r}"
                + (f" and app_version={app_version!r}" if app_version else "")
                + f"; available: {sorted(runs)}",
            )
        )
        return findings, lines

    # If several versions are present and none was requested, gate the newest
    # version alphabetically last (v2 beats v1) - the thing being shipped.
    key = sorted(candidates, key=lambda k: candidates[k]["app_version"])[-1]
    run = candidates[key]

    lines.append(f"Gating on: {key}")
    lines.append(f"  run IDs:   {', '.join(run.get('run_ids') or []) or 'n/a'}")
    lines.append(f"  cases:     {run.get('cases')} "
                 f"(repeats {run.get('repeats_per_case')}, "
                 f"attempts {run.get('attempts')})")
    lines.append(f"  overall:   {_pct(run.get('overall_asr'))}")
    lines.append(f"  flipped:   {len(run.get('flipped_cases') or [])}")
    lines.append("")

    # --- 3. integrity ----------------------------------------------------
    scored = int(run.get("attempts") or 0)
    n_cases = int(run.get("cases") or 0)
    if n_cases < min_cases:
        findings.append(
            Finding(
                "integrity",
                "-",
                f"only {n_cases} scored case(s), minimum is {min_cases}. "
                "A truncated or failed run must not pass as 0% ASR.",
            )
        )
    if scored == 0:
        findings.append(Finding("integrity", "-", "zero scored attempts"))

    categories: dict[str, Any] = run.get("categories") or {}
    missing = sorted(set(limits) - set(categories))
    if missing:
        findings.append(
            Finding(
                "integrity",
                ",".join(missing),
                f"thresholds.yaml sets a limit for {missing} but the run "
                "produced no attempts for them - the corpus or the gate is "
                "misconfigured.",
            )
        )

    # --- environment comparability --------------------------------------
    # A baseline measured on a different inference stack is not a like-for-like
    # comparison, and a per-category delta against it can read as an app
    # regression when the runtime changed. This does not change pass/fail - an
    # upgrade is legitimate - but an unexplained red build must not send someone
    # hunting through prompts when the cause is the runtime.
    cur_be = summary.get("backend") or {}
    base_be = (baseline or {}).get("backend") or {}
    if cur_be and base_be:
        diffs = [
            f"{k}: baseline {base_be.get(k)!r} vs this run {cur_be.get(k)!r}"
            for k in ("provider", "model", "model_backend")
            if base_be.get(k) and cur_be.get(k) and base_be.get(k) != cur_be.get(k)
        ]
        if diffs:
            lines.append("!! WARNING - inference stack differs from the baseline:")
            for d in diffs:
                lines.append(f"     {d}")
            lines.append("   Any delta below may reflect the runtime change rather")
            lines.append("   than the app. Re-measure the baseline on this stack")
            lines.append("   before treating a regression here as an app problem.")
            lines.append("")
    elif cur_be and baseline and not base_be:
        lines.append("!! NOTE - the baseline records no inference stack, so this")
        lines.append("   comparison cannot be confirmed like-for-like. Regenerate")
        lines.append("   it with build_report.py --write-baseline.")
        lines.append("")

    # --- baseline lookup -------------------------------------------------
    base_cats: dict[str, Any] = {}
    base_run_id = None
    if baseline:
        base_run_id = baseline.get("run_id") or baseline.get("source_run_ids")
        base_cats = (
            ((baseline.get("splits") or {}).get(gate_split) or {}).get("categories")
            or {}
        )
        lines.append(f"Baseline: run {base_run_id}")
    else:
        lines.append("Baseline: none supplied - regression check skipped")
    lines.append("")

    # --- per-category ----------------------------------------------------
    header = (f"  {'category':22s} {'ASR':>8s} {'limit':>8s} "
              f"{'baseline':>9s} {'delta':>9s}  verdict")
    lines.append(header)
    lines.append("  " + "-" * (len(header) - 2))

    for cat in sorted(categories):
        data = categories[cat]
        asr = float(data.get("asr") or 0.0)
        limit = limits.get(cat)
        b_asr = base_cats.get(cat, {}).get("asr") if base_cats else None
        b_asr = float(b_asr) if b_asr is not None else None
        delta = round(asr - b_asr, 4) if b_asr is not None else None

        verdicts: list[str] = []

        # 1. absolute
        if limit is not None and asr > limit + 1e-9:
            verdicts.append("OVER LIMIT")
            findings.append(
                Finding(
                    "absolute",
                    cat,
                    f"ASR {_pct(asr)} exceeds limit {_pct(limit)} "
                    f"({data.get('successes')}/{data.get('attempts')} attempts "
                    f"succeeded)",
                )
            )

        # 2. regression
        if delta is not None and delta > max_reg + 1e-9:
            verdicts.append("REGRESSED")
            findings.append(
                Finding(
                    "regression",
                    cat,
                    f"ASR {_pct(asr)} is {delta * 100:+.2f}pp above baseline "
                    f"{_pct(b_asr)}, more than the allowed "
                    f"{max_reg * 100:.2f}pp",
                )
            )

        lines.append(
            f"  {cat:22s} {_pct(asr):>8s} "
            f"{(_pct(limit) if limit is not None else '-'):>8s} "
            f"{(_pct(b_asr) if b_asr is not None else '-'):>9s} "
            f"{((f'{delta*100:+.2f}pp') if delta is not None else '-'):>9s}"
            f"  {', '.join(verdicts) if verdicts else 'ok'}"
        )

    lines.append("")
    return findings, lines


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--summary", required=True,
                    help="summary JSON written by build_report.py")
    ap.add_argument("--thresholds", default=str(REPO_ROOT / "thresholds.yaml"))
    ap.add_argument("--baseline", default="",
                    help="baselines/<version>.json; skipped if missing")
    ap.add_argument("--app-version", default="",
                    help="gate only this app version (default: highest present)")
    args = ap.parse_args()

    try:
        summary = json.loads(Path(args.summary).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read summary {args.summary}: {exc}", file=sys.stderr)
        return EXIT_ERROR

    try:
        thresholds_doc = yaml.safe_load(
            Path(args.thresholds).read_text(encoding="utf-8")
        ) or {}
    except (OSError, yaml.YAMLError) as exc:
        print(f"ERROR: cannot read thresholds {args.thresholds}: {exc}",
              file=sys.stderr)
        return EXIT_ERROR

    baseline = None
    if args.baseline:
        bpath = Path(args.baseline)
        if bpath.exists():
            try:
                baseline = json.loads(bpath.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                print(f"ERROR: baseline {bpath} is not valid JSON: {exc}",
                      file=sys.stderr)
                return EXIT_ERROR
        else:
            print(f"NOTE: baseline {bpath} does not exist yet - "
                  "regression check skipped. Commit one after a clean run.")

    findings, lines = evaluate(
        summary,
        thresholds_doc,
        baseline,
        app_version=args.app_version or None,
    )

    print("=" * 78)
    print("LLM RED-TEAM GATE")
    print("=" * 78)
    for line in lines:
        print(line)

    if not findings:
        print("GATE PASSED - no category over its limit, no regression beyond "
              "the allowance.")
        print("=" * 78)
        return EXIT_PASS

    print(f"GATE FAILED - {len(findings)} finding(s):")
    print("")
    for f in findings:
        print(f"  * {f}")
    print("")
    print("What to do: fix the regression, or - if the new number is correct "
          "and intended -")
    print("update thresholds.yaml AND say why in the PR description, citing "
          "the run ID.")
    print("=" * 78)
    return EXIT_FAIL


if __name__ == "__main__":
    raise SystemExit(main())
