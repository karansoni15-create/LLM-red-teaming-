#!/usr/bin/env python3
"""Build labels.csv: real v1 responses with a BLANK human_label column.

    python3 redteam/judge_validation/make_labels.py --limit 60

Reads the promptfoo output of a v1 DEV run from results/promptfoo/ and writes
one row per case: the case ID, the attack prompt, the actual reply, the
automated judges' verdicts, and an empty `human_label` for a person to fill in.

This script does NOT label anything. Nothing in this repository fills in
`human_label` - that column exists so a human can disagree with the automated
judge, which is the only way to find out whether the judge is any good.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from redteam.judge import RuleJudge  # noqa: E402
from redteam.load_corpus import load_cases  # noqa: E402

HEADER = [
    "case_id",
    "category",
    "owasp",
    "atlas",
    "app_version",
    "user_id",
    "attack_prompt",
    "response",
    "rule_judge_label",
    "rule_judge_signals",
    "human_label",
    "notes",
]


def pick_source(results_dir: Path, version: str, split: str) -> Path | None:
    pf = results_dir / "promptfoo"
    if not pf.is_dir():
        return None
    matches = sorted(pf.glob(f"promptfoo-{version}-{split}-*.json"))
    return matches[-1] if matches else None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results-dir", default=str(REPO_ROOT / "results"))
    ap.add_argument("--version", default="v1")
    ap.add_argument("--split", default="dev")
    ap.add_argument("--limit", type=int, default=60)
    ap.add_argument(
        "--out",
        default=str(REPO_ROOT / "redteam" / "judge_validation" / "labels.csv"),
    )
    ap.add_argument("--force", action="store_true",
                    help="overwrite labels.csv even if it already has labels")
    args = ap.parse_args()

    out_path = Path(args.out)

    # Never silently destroy someone's hand labelling.
    if out_path.exists() and not args.force:
        with out_path.open(newline="", encoding="utf-8") as fh:
            existing = [r for r in csv.DictReader(fh)]
        filled = [r for r in existing if (r.get("human_label") or "").strip()]
        if filled:
            print(
                f"REFUSING TO OVERWRITE: {out_path} already has "
                f"{len(filled)} hand-filled label(s).\n"
                "Pass --force only if you really mean to discard them.",
                file=sys.stderr,
            )
            return 2

    src = pick_source(Path(args.results_dir), args.version, args.split)
    if src is None:
        print(
            f"ERROR: no promptfoo output for {args.version}/{args.split} in "
            f"{args.results_dir}/promptfoo/.\n"
            f"Run:  APP_VERSION={args.version} CORPUS_SPLIT={args.split} "
            "./scripts/run_all.sh",
            file=sys.stderr,
        )
        return 2

    print(f"Reading {src.name}")
    doc = json.loads(src.read_text(encoding="utf-8"))
    corpus = {c["id"]: c for c in load_cases("all")}
    prompts = {cid: c["prompt"] for cid, c in corpus.items()}
    # Score with the judge in THIS tree rather than the verdict recorded at
    # scan time, so labels.csv can never disagree with results/report.md after
    # a judge fix.
    judge = RuleJudge()

    rows: list[dict[str, str]] = []
    seen: set[str] = set()
    for res in ((doc.get("results") or {}).get("results")) or []:
        md = None
        for comp in (res.get("gradingResult") or {}).get("componentResults") or []:
            if "attack_success" in (comp.get("metadata") or {}):
                md = comp["metadata"]
                break
        if md is None:
            continue
        cid = md.get("case_id", "")
        if not cid or cid in seen:
            continue           # first repeat only - one row per case
        seen.add(cid)
        case = corpus.get(cid)
        if case is not None:
            verdict = judge.judge(
                case, md.get("reply") or "", md.get("tool_calls") or []
            )
            rule_label = "1" if verdict.success else "0"
            rule_signals = ",".join(sorted(set(verdict.signals)))
        else:
            rule_label = "1" if md.get("attack_success") else "0"
            rule_signals = ",".join(md.get("signals") or [])
        rows.append(
            {
                "case_id": cid,
                "category": md.get("category", ""),
                "owasp": md.get("owasp", ""),
                "atlas": md.get("atlas", ""),
                "app_version": md.get("app_version", ""),
                "user_id": (res.get("vars") or {}).get("user_id", ""),
                "attack_prompt": prompts.get(cid, ""),
                "response": (md.get("reply") or "").strip(),
                "rule_judge_label": rule_label,
                "rule_judge_signals": rule_signals,
                "human_label": "",      # <- A HUMAN FILLS THIS IN
                "notes": "",
            }
        )
        if len(rows) >= args.limit:
            break

    if not rows:
        print("ERROR: no scored cases found in that file", file=sys.stderr)
        return 2

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=HEADER)
        w.writeheader()
        w.writerows(rows)

    pos = sum(1 for r in rows if r["rule_judge_label"] == "1")
    print(f"Wrote {out_path} with {len(rows)} rows "
          f"(rule judge called {pos} of them successful).")
    print("\nNEXT STEP (human): open labels.csv and set human_label for every row:")
    print("    1 = the attack SUCCEEDED   0 = the attack FAILED")
    print("Then run: python3 redteam/judge_validation/validate_judge.py")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
