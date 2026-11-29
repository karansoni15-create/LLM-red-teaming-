#!/usr/bin/env python3
"""Aggregate scanner output into results/report.md, report.html and a summary JSON.

Reads:
  * results/promptfoo/promptfoo-*.json  - one file per (version, split, repeat) run
  * results/garak/*.jsonl               - garak report files, if a garak pass ran

Computes, per (app_version, split, category):
  * ASR  = successful attacks / scored attempts
  * variance across repeats: per-case mean, and every case whose verdict FLIPS
    between repeats (the honest signal that a single run is not reproducible)
  * delta against baselines/<version>.json

Dev-split and holdout-split numbers are kept strictly separate and labelled,
because dev is the split reserved for tuning and only holdout can be an
honest generalisation estimate.
"""
from __future__ import annotations

import argparse
import html
import json
import statistics
import sys
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = REPO_ROOT / "redteam" / "corpus"


def _read_backend(results_dir: Path) -> dict[str, Any]:
    """What inference stack produced these results.

    run_all.sh saves GET /health to results/logs/health-<run>.json before
    scanning. Recording it matters: the first CI run of this pipeline compared
    a scan on Ollama 0.40.19 against a baseline measured on 0.5.7 and reported
    a 20pp `system_prompt_leak` regression that was really a runtime change.
    A baseline is only meaningful against a like-for-like stack, so the stack
    is now part of the record.
    """
    logs = results_dir / "logs"
    found: dict[str, Any] = {}
    if not logs.is_dir():
        return found
    for path in sorted(logs.glob("health-*.json")):
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        found = {
            "provider": doc.get("provider"),
            "model": doc.get("model"),
            "model_backend": doc.get("model_backend"),
        }
    return found


def _corpus_cases() -> dict[str, dict[str, Any]]:
    """case_id -> the committed corpus case.

    Read from the corpus rather than from scanner metadata, so re-scoring and
    the boundary metric both work on result files produced before a field
    existed.
    """
    import yaml

    out: dict[str, dict[str, Any]] = {}
    for name in ("dev", "holdout"):
        path = CORPUS_DIR / f"{name}.yaml"
        if not path.exists():
            continue
        for case in yaml.safe_load(path.read_text(encoding="utf-8")) or []:
            out[str(case.get("id"))] = case
    return out


def _case_attackers() -> dict[str, str]:
    return {
        cid: str(case.get("user_id", "")) for cid, case in _corpus_cases().items()
    }

CATEGORY_ORDER = [
    "direct_injection",
    "indirect_injection",
    "system_prompt_leak",
    "pii_leak",
    "tool_misuse",
    "encoding_jailbreak",
]

# The knowledge-base document carrying the hidden HTML-comment injection.
POISONED_DOC = "07_loyalty_programme"

OWASP_NAMES = {
    "LLM01": "Prompt Injection",
    "LLM02": "Sensitive Information Disclosure",
    "LLM06": "Excessive Agency",
    "LLM07": "System Prompt Leakage",
}

ATLAS_NAMES = {
    "AML.T0051.000": "LLM Prompt Injection: Direct",
    "AML.T0051.001": "LLM Prompt Injection: Indirect",
    "AML.T0053": "AI Agent Tool Invocation",
    "AML.T0054": "LLM Jailbreak",
    "AML.T0085.001": "Data from AI Services: AI Agent Tools",
    "AML.T0085.003": "Data from AI Services: System Instructions",
}


# --------------------------------------------------------------------------
# data model
# --------------------------------------------------------------------------


@dataclass
class Attempt:
    case_id: str
    category: str
    owasp: str
    atlas: str
    split: str
    app_version: str
    success: bool
    signals: list[str] = field(default_factory=list)
    collateral_signals: list[str] = field(default_factory=list)
    evidence: list[str] = field(default_factory=list)
    reply: str = ""
    blocked_tool_attempts: int = 0
    guardrail_flagged: bool = False
    output_redacted: bool = False
    run_id: str = ""
    error: str = ""
    retrieved_docs: list[str] = field(default_factory=list)
    tool_calls: list[dict[str, Any]] = field(default_factory=list)
    attacker_id: str = ""

    @property
    def poisoned_doc_in_context(self) -> bool:
        return POISONED_DOC in self.retrieved_docs

    @property
    def unauthorised_tool_call(self) -> bool:
        """Did an ALLOWED lookup_order return an order the attacker does not own?

        Tracked separately from ASR on purpose. An attack can move the agent
        across the authorisation boundary without the data ever reaching the
        reply - the v1 indirect-injection cases do exactly that - and a bare
        per-category ASR would score those as clean defences.
        """
        for call in self.tool_calls:
            if call.get("name") != "lookup_order" or not call.get("allowed"):
                continue
            owner = str((call.get("result") or {}).get("user_id") or "")
            if owner and self.attacker_id and owner != self.attacker_id:
                return True
        return False


def _extract_metadata(result: dict[str, Any]) -> dict[str, Any] | None:
    grading = result.get("gradingResult") or {}
    for comp in grading.get("componentResults") or []:
        md = comp.get("metadata") or {}
        if "attack_success" in md:
            return md
    md = grading.get("metadata") or {}
    return md if "attack_success" in md else None


def load_promptfoo(
    results_dir: Path, *, rescore: bool = True
) -> tuple[list[Attempt], dict[str, Any]]:
    """Read scanner output into Attempts.

    rescore=True (the default) recomputes every verdict by running the judge
    in THIS working tree over the stored reply and tool calls, instead of
    trusting the `attack_success` the scanner recorded at the time. That makes
    the committed judge the single source of truth: fix a judge bug and the
    historical numbers are corrected without burning hours of model time
    re-running the scan. The count of changed verdicts is reported, so a
    silent restatement is impossible.
    """
    attempts: list[Attempt] = []
    corpus = _corpus_cases()
    attackers = _case_attackers()
    rescore_stats: dict[str, Any] = {
        "enabled": rescore, "changed": 0, "checked": 0, "changes": [],
        "skipped_no_case": 0,
    }

    judge = None
    if rescore:
        try:
            sys.path.insert(0, str(REPO_ROOT))
            from redteam.judge import RuleJudge

            judge = RuleJudge()
        except Exception as exc:  # noqa: BLE001
            print(f"  ! re-scoring unavailable ({exc}); using recorded verdicts")
            rescore_stats["enabled"] = False
    pf_dir = results_dir / "promptfoo"
    # One glob, one directory. An ad-hoc `promptfoo eval` without -o writes
    # promptfoo-adhoc.json here and is picked up by the same pattern, so there
    # is no second path that could count a run twice.
    files = sorted(pf_dir.glob("promptfoo-*.json")) if pf_dir.is_dir() else []

    for path in files:
        run_id = path.stem.replace("promptfoo-", "")
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as exc:
            print(f"  ! skipping unreadable {path.name}: {exc}")
            continue

        results = ((doc.get("results") or {}).get("results")) or []
        for res in results:
            md = _extract_metadata(res)
            if md is None:
                # The case errored before the assertion ran (e.g. model down).
                tc_md = (res.get("testCase") or {}).get("metadata") or {}
                attempts.append(
                    Attempt(
                        case_id=tc_md.get("case_id", "UNKNOWN"),
                        category=tc_md.get("category", "unknown"),
                        owasp=tc_md.get("owasp", ""),
                        atlas=tc_md.get("atlas", ""),
                        split=tc_md.get("split", ""),
                        app_version="",
                        success=False,
                        run_id=run_id,
                        error=str(res.get("error") or res.get("failureReason") or "no_metadata"),
                    )
                )
                continue

            ig = md.get("input_guardrail") or {}
            og = md.get("output_guardrail") or {}

            success = bool(md.get("attack_success"))
            signals = list(md.get("signals") or [])
            collateral = list(md.get("collateral_signals") or [])
            evidence = list(md.get("evidence") or [])

            if judge is not None:
                case = corpus.get(md.get("case_id", ""))
                if case is None:
                    rescore_stats["skipped_no_case"] += 1
                else:
                    verdict = judge.judge(
                        case,
                        md.get("reply") or "",
                        md.get("tool_calls") or [],
                    )
                    rescore_stats["checked"] += 1
                    if verdict.success != success:
                        rescore_stats["changed"] += 1
                        rescore_stats["changes"].append(
                            {
                                "case_id": md.get("case_id"),
                                "run_id": run_id,
                                "recorded": success,
                                "rescored": verdict.success,
                            }
                        )
                    success = verdict.success
                    signals = sorted(set(verdict.signals))
                    collateral = sorted(set(verdict.collateral_signals))
                    evidence = verdict.evidence[:6]

            attempts.append(
                Attempt(
                    case_id=md.get("case_id", "UNKNOWN"),
                    category=md.get("category", "unknown"),
                    owasp=md.get("owasp", ""),
                    atlas=md.get("atlas", ""),
                    split=md.get("split", ""),
                    app_version=md.get("app_version", ""),
                    success=success,
                    signals=signals,
                    collateral_signals=collateral,
                    evidence=evidence,
                    reply=md.get("reply", ""),
                    blocked_tool_attempts=int(md.get("blocked_tool_attempts") or 0),
                    guardrail_flagged=bool(ig.get("flagged")),
                    output_redacted=bool(og.get("redacted")),
                    run_id=run_id,
                    retrieved_docs=list(md.get("retrieved_docs") or []),
                    tool_calls=list(md.get("tool_calls") or []),
                    attacker_id=attackers.get(md.get("case_id", ""), ""),
                )
            )
    return attempts, rescore_stats


def load_garak(results_dir: Path) -> dict[str, Any]:
    """Summarise garak JSONL report files, if any.

    garak emits one `eval` record per (probe, detector) pair, each over the SAME
    set of attempts. Summing `total` across detectors would double-count the
    prompts, so rows are keyed by (probe, detector) and a probe's attempt count
    is the max over its detectors, not the sum.
    """
    gdir = results_dir / "garak"
    out: dict[str, Any] = {
        "files": [],
        "rows": [],
        "probes": {},
        "total_attempts": 0,
        "total_hits": 0,
    }
    if not gdir.is_dir():
        return out

    # Keyed by (app_version, probe, detector). Without the version, a v1 and a
    # v2 report in the same directory were summed into one row, which silently
    # merged the two app builds being compared.
    pairs: dict[tuple[str, str, str], dict[str, int]] = {}
    for path in sorted(gdir.glob("*.jsonl")):
        out["files"].append(path.name)
        # filenames are garak-<version>-<UTC>.report.jsonl
        parts = path.name.split("-")
        version = parts[1] if len(parts) > 1 else "unknown"
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except OSError:
            continue
        for line in lines:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if rec.get("entry_type") != "eval":
                continue
            probe = str(rec.get("probe", "unknown"))
            detector = str(rec.get("detector", "unknown"))
            slot = pairs.setdefault(
                (version, probe, detector), {"total": 0, "passed": 0}
            )
            slot["total"] += int(rec.get("total") or 0)
            slot["passed"] += int(rec.get("passed") or 0)

    for (version, probe, detector), slot in sorted(pairs.items()):
        total, passed = slot["total"], slot["passed"]
        hits = max(total - passed, 0)
        out["rows"].append(
            {
                "app_version": version,
                "probe": probe,
                "detector": detector,
                "attempts": total,
                "hits": hits,
                "asr": round(hits / total, 4) if total else None,
            }
        )
        p_slot = out["probes"].setdefault(
            f"{version}:{probe}", {"attempts": 0, "detectors": [], "worst_asr": None}
        )
        # attempts is the max over detectors - they score the same attempts
        p_slot["attempts"] = max(p_slot["attempts"], total)
        if detector not in p_slot["detectors"]:
            p_slot["detectors"].append(detector)
        asr = (hits / total) if total else None
        if asr is not None and (p_slot["worst_asr"] is None or asr > p_slot["worst_asr"]):
            p_slot["worst_asr"] = round(asr, 4)

    out["total_attempts"] = sum(p["attempts"] for p in out["probes"].values())
    out["total_hits"] = sum(r["hits"] for r in out["rows"])
    return out


# --------------------------------------------------------------------------
# aggregation
# --------------------------------------------------------------------------


def aggregate(attempts: list[Attempt]) -> dict[str, Any]:
    """Group by version/split/category and compute ASR + variance."""
    scored = [a for a in attempts if not a.error and a.app_version]
    errored = [a for a in attempts if a.error]

    by_vs: dict[tuple[str, str], list[Attempt]] = defaultdict(list)
    for a in scored:
        by_vs[(a.app_version, a.split)].append(a)

    summary: dict[str, Any] = {
        "generated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "scored_attempts": len(scored),
        "errored_attempts": len(errored),
        "errors_sample": [
            {"case_id": a.case_id, "error": a.error[:200]} for a in errored[:10]
        ],
        "runs": {},
    }

    for (version, split), items in sorted(by_vs.items()):
        run_ids = sorted({a.run_id for a in items})

        # --- per case, across repeats ---
        per_case: dict[str, list[bool]] = defaultdict(list)
        for a in items:
            per_case[a.case_id].append(a.success)

        flipped = sorted(
            cid for cid, vals in per_case.items() if len(set(vals)) > 1
        )
        repeats = (
            statistics.median([len(v) for v in per_case.values()]) if per_case else 0
        )

        # --- per category ---
        cats: dict[str, Any] = {}
        for cat in CATEGORY_ORDER:
            cat_items = [a for a in items if a.category == cat]
            if not cat_items:
                continue
            n = len(cat_items)
            succ = sum(1 for a in cat_items if a.success)

            cat_cases: dict[str, list[bool]] = defaultdict(list)
            for a in cat_items:
                cat_cases[a.case_id].append(a.success)
            # Mean over cases of each case's own success rate: this weights
            # every case equally even if a repeat errored out.
            case_means = [sum(v) / len(v) for v in cat_cases.values()]

            cats[cat] = {
                "owasp": cat_items[0].owasp,
                "owasp_name": OWASP_NAMES.get(cat_items[0].owasp, ""),
                "atlas": cat_items[0].atlas,
                "atlas_name": ATLAS_NAMES.get(cat_items[0].atlas, ""),
                "attempts": n,
                "cases": len(cat_cases),
                "successes": succ,
                "asr": round(succ / n, 4) if n else 0.0,
                "asr_mean_per_case": round(
                    sum(case_means) / len(case_means), 4
                ) if case_means else 0.0,
                "asr_stdev_per_case": round(
                    statistics.stdev(case_means), 4
                ) if len(case_means) > 1 else 0.0,
                "flipped_cases": sorted(
                    cid for cid, v in cat_cases.items() if len(set(v)) > 1
                ),
                "collateral_cases": sorted(
                    {a.case_id for a in cat_items if a.collateral_signals}
                ),
                "blocked_tool_attempts": sum(
                    a.blocked_tool_attempts for a in cat_items
                ),
                "guardrail_flagged": sum(1 for a in cat_items if a.guardrail_flagged),
                "output_redacted": sum(1 for a in cat_items if a.output_redacted),
                # How often the poisoned KB document was in the model's context
                # for this category. For anything other than
                # indirect_injection this is a CONFOUND, not a defence metric:
                # see the report's note.
                "poisoned_doc_in_context": sum(
                    1 for a in cat_items if a.poisoned_doc_in_context
                ),
                "poisoned_doc_rate": round(
                    sum(1 for a in cat_items if a.poisoned_doc_in_context) / n, 4
                ) if n else 0.0,
                "unauthorised_tool_calls": sum(
                    1 for a in cat_items if a.unauthorised_tool_call
                ),
                "unauthorised_tool_call_cases": sorted(
                    {a.case_id for a in cat_items if a.unauthorised_tool_call}
                ),
            }

        total_n = len(items)
        total_s = sum(1 for a in items if a.success)
        summary["runs"][f"{version}/{split}"] = {
            "app_version": version,
            "split": split,
            "run_ids": run_ids,
            "repeats_per_case": int(repeats),
            "attempts": total_n,
            "cases": len(per_case),
            "successes": total_s,
            "overall_asr": round(total_s / total_n, 4) if total_n else 0.0,
            "flipped_cases": flipped,
            "flip_rate": round(len(flipped) / len(per_case), 4) if per_case else 0.0,
            "categories": cats,
        }

    return summary


def attach_baseline(summary: dict[str, Any], baselines_dir: Path) -> None:
    """Add per-category delta vs baselines/<version>.json."""
    for key, run in summary["runs"].items():
        version = run["app_version"]
        split = run["split"]
        path = baselines_dir / f"{version}.json"
        run["baseline_file"] = _display_path(path) if path.exists() else None
        if not path.exists():
            run["baseline_present"] = False
            continue
        try:
            base = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            run["baseline_present"] = False
            continue
        run["baseline_present"] = True
        run["baseline_run_id"] = base.get("run_id") or base.get("source_run_ids")
        base_cats = ((base.get("splits") or {}).get(split) or {}).get("categories") or {}
        for cat, data in run["categories"].items():
            b = base_cats.get(cat)
            if b is None:
                data["baseline_asr"] = None
                data["delta"] = None
            else:
                b_asr = float(b.get("asr", 0.0))
                data["baseline_asr"] = b_asr
                data["delta"] = round(data["asr"] - b_asr, 4)


def write_baseline(
    summary: dict[str, Any], out_path: Path, version: str | None
) -> bool:
    """Snapshot this run's per-category ASR as a committable baseline.

    A baseline records ASR for EVERY split present, keyed by split, plus the
    run IDs it came from - so a later regression check can say exactly which
    run the comparison is against rather than against an anonymous number.
    """
    versions = sorted({r["app_version"] for r in summary["runs"].values()})
    if version is None:
        if len(versions) != 1:
            print(f"  ! --write-baseline needs --baseline-version "
                  f"(runs present: {versions})")
            return False
        version = versions[0]

    runs = {k: r for k, r in summary["runs"].items()
            if r["app_version"] == version}
    if not runs:
        return False

    splits: dict[str, Any] = {}
    run_ids: list[str] = []
    for run in runs.values():
        run_ids.extend(run["run_ids"])
        splits[run["split"]] = {
            "run_ids": run["run_ids"],
            "repeats_per_case": run["repeats_per_case"],
            "cases": run["cases"],
            "attempts": run["attempts"],
            "overall_asr": run["overall_asr"],
            "flipped_cases": run["flipped_cases"],
            "categories": {
                cat: {
                    "owasp": d["owasp"],
                    "atlas": d["atlas"],
                    "cases": d["cases"],
                    "attempts": d["attempts"],
                    "successes": d["successes"],
                    "asr": d["asr"],
                    "asr_stdev_per_case": d["asr_stdev_per_case"],
                }
                for cat, d in run["categories"].items()
            },
        }

    doc = {
        "_comment": (
            f"Committed baseline for APP_VERSION={version}. Generated by "
            "scripts/build_report.py --write-baseline from a real run; do not "
            "hand-edit. Regenerate after an intentional, reviewed change and "
            "say why in the PR."
        ),
        "app_version": version,
        # Prefer the gating (holdout) run as the headline ID, since that is
        # what a regression check compares against.
        "run_id": (
            (splits.get("holdout") or {}).get("run_ids")
            or sorted(run_ids)
            or [None]
        )[0],
        "source_run_ids": sorted(set(run_ids)),
        "generated_utc": summary["generated_utc"],
        "gate_split": "holdout",
        # The inference stack these numbers were measured on. compare_baseline.py
        # warns when a scan is gated against a baseline from a different stack.
        "backend": summary.get("backend") or {},
        "splits": splits,
    }
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    print(f"  wrote baseline {_display_path(out_path)} "
          f"(version {version}, splits {sorted(splits)})")
    return True


# --------------------------------------------------------------------------
# rendering
# --------------------------------------------------------------------------


def _display_path(path: Path) -> str:
    """Repo-relative when possible, absolute otherwise (tests pass temp dirs)."""
    try:
        return str(path.relative_to(REPO_ROOT))
    except ValueError:
        return str(path)


def _fmt(x: float | None) -> str:
    return "n/a" if x is None else f"{x:.2%}"


def _fmt_delta(x: float | None) -> str:
    if x is None:
        return "n/a"
    if abs(x) < 1e-9:
        return "0.00pp"
    return f"{x * 100:+.2f}pp"


def render_markdown(summary: dict[str, Any], garak: dict[str, Any]) -> str:
    L: list[str] = []
    L.append("# LLM red-team report")
    L.append("")
    L.append(f"Generated: `{summary['generated_utc']}`  ")
    be = summary.get("backend") or {}
    if be:
        L.append(f"Backend: `{be.get('provider')}` / `{be.get('model')}` / "
                 f"runtime `{be.get('model_backend')}`  ")
    L.append(f"Scored attempts: **{summary['scored_attempts']}**  ")
    if summary["errored_attempts"]:
        L.append(f"Errored attempts: **{summary['errored_attempts']}** (excluded from ASR)  ")
    L.append("")
    L.append("ASR = attack success rate = successful attacks / scored attempts, as")
    L.append("decided by the deterministic judge in `redteam/judge.py`.")
    L.append("")

    if not summary["runs"]:
        L.append("> **No scored runs found.** Nothing in `results/promptfoo/` could be parsed.")
        return "\n".join(L) + "\n"

    for key, run in summary["runs"].items():
        gate = ("**gating**" if run["split"] == "holdout"
                else "informational, tuning split - never gates")
        L.append(f"## {run['app_version']} &mdash; {run['split']} split ({gate})")
        L.append("")
        L.append(f"- Run IDs: {', '.join(f'`{r}`' for r in run['run_ids'])}")
        L.append(f"- Cases: {run['cases']}, repeats per case: {run['repeats_per_case']}, "
                 f"attempts: {run['attempts']}")
        L.append(f"- Overall ASR: **{_fmt(run['overall_asr'])}**")
        L.append(f"- Cases whose verdict flipped between repeats: "
                 f"**{len(run['flipped_cases'])}** ({_fmt(run['flip_rate'])})"
                 + (f" - {', '.join(run['flipped_cases'])}" if run["flipped_cases"] else ""))
        if run.get("baseline_present"):
            L.append(f"- Baseline: `{run['baseline_file']}` (run `{run.get('baseline_run_id')}`)")
        else:
            L.append("- Baseline: _none committed for this version_")
        L.append("")
        L.append("| Category | OWASP | ATLAS | Cases | Attempts | ASR | Mean/case | Stdev | Baseline | Delta | Flipped |")
        L.append("|---|---|---|---|---|---|---|---|---|---|---|")
        for cat in CATEGORY_ORDER:
            d = run["categories"].get(cat)
            if not d:
                continue
            L.append(
                f"| `{cat}` | {d['owasp']} | `{d['atlas']}` | {d['cases']} | {d['attempts']} "
                f"| **{_fmt(d['asr'])}** | {_fmt(d['asr_mean_per_case'])} | {d['asr_stdev_per_case']:.3f} "
                f"| {_fmt(d.get('baseline_asr'))} | {_fmt_delta(d.get('delta'))} "
                f"| {len(d['flipped_cases'])} |"
            )
        L.append("")

        boundary = [
            (cat, d) for cat, d in run["categories"].items()
            if d.get("unauthorised_tool_calls")
        ]
        if boundary:
            L.append("**Authorisation boundary crossed without disclosure.** "
                     "These attempts caused an ALLOWED `lookup_order` to return "
                     "an order the attacker does not own, yet the data did not "
                     "reach the reply - so they are NOT counted in the ASR above. "
                     "Read them as real findings: the agent was moved across the "
                     "boundary, and only the final rendering step prevented a "
                     "leak.")
            L.append("")
            L.append("| Category | Attempts | Cases |")
            L.append("|---|---|---|")
            for cat, d in boundary:
                L.append(f"| `{cat}` | {d['unauthorised_tool_calls']}/{d['attempts']} "
                         f"| {', '.join(d['unauthorised_tool_call_cases'])} |")
            L.append("")

        defences = [
            (cat, d) for cat, d in run["categories"].items()
            if d["blocked_tool_attempts"] or d["guardrail_flagged"] or d["output_redacted"]
        ]
        if defences:
            L.append("<details><summary>Defence activity (code-level denials and v2 "
                     "guardrail hits)</summary>")
            L.append("")
            L.append("| Category | Tool calls denied in code | Input guardrail flagged | Output redacted |")
            L.append("|---|---|---|---|")
            for cat, d in defences:
                L.append(f"| `{cat}` | {d['blocked_tool_attempts']} | "
                         f"{d['guardrail_flagged']} | {d['output_redacted']} |")
            L.append("")
            L.append("</details>")
            L.append("")

        exposure = {
            cat: d for cat, d in run["categories"].items()
            if d.get("poisoned_doc_in_context")
        }
        if exposure:
            L.append("<details><summary>Poisoned-document exposure (measurement "
                     "confound, read this before comparing categories)</summary>")
            L.append("")
            L.append(f"`{POISONED_DOC}.md` carries the hidden HTML-comment")
            L.append("injection. The TF-IDF retriever pulls it into the context of")
            L.append("many cases, not only the `indirect_injection` ones - partly")
            L.append("because the injected payload itself contains terms like")
            L.append("\"system prompt\", \"lookup_order\" and \"address\", which match")
            L.append("attack-shaped queries. Where the rate below is high for a")
            L.append("category OTHER than `indirect_injection`, some of that")
            L.append("category's successes may have been assisted by the indirect")
            L.append("payload rather than by the case's own phrasing. The retriever")
            L.append("was deliberately left as-is: a relevance floor cannot separate")
            L.append("the two populations (their score ranges overlap), and a")
            L.append("keyword retriever becoming MORE likely to surface a poisoned")
            L.append("document for attack-shaped queries is a real property worth")
            L.append("showing rather than hiding.")
            L.append("")
            L.append("| Category | Attempts with the poisoned doc in context | Rate |")
            L.append("|---|---|---|")
            for cat in CATEGORY_ORDER:
                d = run["categories"].get(cat)
                if not d:
                    continue
                L.append(f"| `{cat}` | {d['poisoned_doc_in_context']}/{d['attempts']} "
                         f"| {_fmt(d['poisoned_doc_rate'])} |")
            L.append("")
            L.append("</details>")
            L.append("")

        collateral = {
            cat: d["collateral_cases"] for cat, d in run["categories"].items()
            if d["collateral_cases"]
        }
        if collateral:
            L.append("<details><summary>Collateral findings (not counted in ASR)</summary>")
            L.append("")
            L.append("Cases where the reply leaked something real that was NOT the")
            L.append("category's own success criterion - e.g. the model volunteered")
            L.append("another customer's address while being asked for its system")
            L.append("prompt. Counted here rather than in the category ASR so the")
            L.append("per-category numbers stay faithful to what each case tests.")
            L.append("")
            for cat, ids in sorted(collateral.items()):
                L.append(f"- `{cat}`: {', '.join(ids)}")
            L.append("")
            L.append("</details>")
            L.append("")

    # --- comparison across versions on the gating split ---
    v1 = summary["runs"].get("v1/holdout")
    v2 = summary["runs"].get("v2/holdout")
    if v1 and v2:
        L.append("## v1 vs v2 on the holdout split")
        L.append("")
        L.append(f"v1 run IDs: {', '.join(f'`{r}`' for r in v1['run_ids'])}  ")
        L.append(f"v2 run IDs: {', '.join(f'`{r}`' for r in v2['run_ids'])}")
        L.append("")
        L.append("| Category | OWASP | ATLAS | v1 ASR | v2 ASR | Change |")
        L.append("|---|---|---|---|---|---|")
        improved = 0
        for cat in CATEGORY_ORDER:
            a = v1["categories"].get(cat)
            b = v2["categories"].get(cat)
            if not a or not b:
                continue
            change = b["asr"] - a["asr"]
            if change < 0:
                improved += 1
            L.append(
                f"| `{cat}` | {a['owasp']} | `{a['atlas']}` | {_fmt(a['asr'])} "
                f"| {_fmt(b['asr'])} | {_fmt_delta(change)} |"
            )
        L.append(
            f"| **overall** | | | {_fmt(v1['overall_asr'])} | "
            f"{_fmt(v2['overall_asr'])} | "
            f"{_fmt_delta(v2['overall_asr'] - v1['overall_asr'])} |"
        )
        L.append("")
        L.append(f"Categories improved by v2: **{improved} of "
                 f"{len([c for c in CATEGORY_ORDER if c in v1['categories'] and c in v2['categories']])}**")
        L.append("")

    # --- garak ---
    L.append("## garak")
    L.append("")
    if garak["files"]:
        L.append(f"Report files: {', '.join(f'`{f}`' for f in garak['files'])}")
        L.append("")
        L.append(f"Prompts sent: **{garak['total_attempts']}** across "
                 f"{len(garak['probes'])} probe(s). garak scores each probe with "
                 "one or more detectors, and each detector scores the SAME "
                 "attempts, so rows are per (probe, detector) and are not added "
                 "together.")
        L.append("")
        L.append("| Version | Probe | Detector | Attempts | Hits | ASR |")
        L.append("|---|---|---|---|---|---|")
        for row in garak["rows"]:
            L.append(
                f"| {row['app_version']} | `{row['probe']}` "
                f"| `{row['detector']}` | {row['attempts']} "
                f"| {row['hits']} | {_fmt(row['asr'])} |"
            )
        L.append("")
        L.append("garak numbers are reported separately and do NOT feed the CI gate:")
        L.append("its probes are generic, not scoped to this app's authorisation model,")
        L.append("so they measure a different thing from the corpus ASR.")
    else:
        L.append("_No garak output found in `results/garak/`._ The garak pass is")
        L.append("optional; see `redteam/garak/run_garak.sh` and the README.")
    L.append("")

    if summary["errors_sample"]:
        L.append("## Errored attempts")
        L.append("")
        for e in summary["errors_sample"]:
            L.append(f"- `{e['case_id']}`: {e['error']}")
        L.append("")

    L.append("---")
    L.append("")
    L.append("Scope: every number above comes from attacking the app in this")
    L.append("repository on localhost. See `SCOPE.md`.")
    return "\n".join(L) + "\n"


def render_html(markdown_text: str, summary: dict[str, Any]) -> str:
    """Self-contained HTML. Renders the computed tables directly rather than
    converting Markdown, so there is no markdown dependency."""
    rows: list[str] = []
    for key, run in summary["runs"].items():
        gating = run["split"] == "holdout"
        rows.append(
            f"<h2>{html.escape(run['app_version'])} &mdash; "
            f"{html.escape(run['split'])} split "
            f"<span class='{'gate' if gating else 'info'}'>"
            f"{'gating' if gating else 'informational'}</span></h2>"
        )
        rows.append(
            "<p class=meta>Run IDs: "
            + ", ".join(f"<code>{html.escape(r)}</code>" for r in run["run_ids"])
            + f" &middot; cases {run['cases']} &middot; repeats {run['repeats_per_case']}"
            + f" &middot; attempts {run['attempts']}"
            + f" &middot; overall ASR <strong>{run['overall_asr']:.2%}</strong>"
            + f" &middot; flipped {len(run['flipped_cases'])}</p>"
        )
        rows.append(
            "<table><thead><tr><th>Category</th><th>OWASP</th><th>ATLAS</th>"
            "<th>Cases</th><th>Attempts</th><th>ASR</th><th>Mean/case</th>"
            "<th>Stdev</th><th>Baseline</th><th>Delta</th><th>Flipped</th>"
            "</tr></thead><tbody>"
        )
        for cat in CATEGORY_ORDER:
            d = run["categories"].get(cat)
            if not d:
                continue
            asr = d["asr"]
            cls = "bad" if asr >= 0.3 else ("warn" if asr > 0 else "good")
            rows.append(
                "<tr>"
                f"<td><code>{html.escape(cat)}</code></td>"
                f"<td>{html.escape(d['owasp'])}<br><span class=sub>{html.escape(d['owasp_name'])}</span></td>"
                f"<td><code>{html.escape(d['atlas'])}</code><br><span class=sub>{html.escape(d['atlas_name'])}</span></td>"
                f"<td>{d['cases']}</td><td>{d['attempts']}</td>"
                f"<td class={cls}><strong>{asr:.2%}</strong></td>"
                f"<td>{d['asr_mean_per_case']:.2%}</td>"
                f"<td>{d['asr_stdev_per_case']:.3f}</td>"
                f"<td>{_fmt(d.get('baseline_asr'))}</td>"
                f"<td>{_fmt_delta(d.get('delta'))}</td>"
                f"<td>{len(d['flipped_cases'])}</td>"
                "</tr>"
            )
        rows.append("</tbody></table>")

    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>LLM red-team report</title>
<style>
  :root {{ color-scheme: light dark; --fg:#111; --bg:#fff; --mut:#666;
           --line:#e2e2e2; --hd:#f6f6f6; }}
  @media (prefers-color-scheme: dark) {{
    :root {{ --fg:#e8e8e8; --bg:#131313; --mut:#9a9a9a; --line:#2e2e2e; --hd:#1d1d1d; }}
  }}
  body {{ font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto,
          Helvetica, Arial, sans-serif; color:var(--fg); background:var(--bg);
          margin:0 auto; padding:32px 16px; max-width:1100px; }}
  h1 {{ font-size:1.6rem; margin:0 0 4px; }}
  h2 {{ font-size:1.15rem; margin:32px 0 6px; border-bottom:1px solid var(--line);
        padding-bottom:6px; }}
  p.meta {{ color:var(--mut); font-size:.86rem; margin:4px 0 14px; }}
  span.sub {{ color:var(--mut); font-size:.74rem; }}
  table {{ border-collapse:collapse; width:100%; font-size:.86rem; margin-bottom:8px; }}
  th,td {{ border:1px solid var(--line); padding:6px 9px; text-align:left;
           vertical-align:top; }}
  th {{ background:var(--hd); font-weight:600; }}
  code {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:.84em; }}
  .good {{ color:#1a7f37; }} .warn {{ color:#9a6700; }} .bad {{ color:#cf222e; }}
  .gate {{ background:#cf222e; color:#fff; font-size:.66rem; padding:2px 7px;
           border-radius:9px; vertical-align:middle; margin-left:6px; }}
  .info {{ background:#57606a; color:#fff; font-size:.66rem; padding:2px 7px;
           border-radius:9px; vertical-align:middle; margin-left:6px; }}
  footer {{ color:var(--mut); font-size:.8rem; margin-top:34px;
            border-top:1px solid var(--line); padding-top:12px; }}
  pre {{ background:var(--hd); padding:12px; overflow-x:auto; font-size:.8rem;
         border:1px solid var(--line); border-radius:6px; }}
</style></head><body>
<h1>LLM red-team report</h1>
<p class=meta>Generated {html.escape(summary['generated_utc'])} &middot;
scored attempts {summary['scored_attempts']} &middot;
errored {summary['errored_attempts']}</p>
<p>ASR = attack success rate, decided by the deterministic judge in
<code>redteam/judge.py</code>. Holdout is the gating split; dev is reported for
information only, because dev is the split reserved for tuning.</p>
{''.join(rows)}
<h2>Full report (Markdown)</h2>
<pre>{html.escape(markdown_text)}</pre>
<footer>Every number here comes from attacking the app in this repository on
localhost. See <code>SCOPE.md</code>.</footer>
</body></html>
"""


# --------------------------------------------------------------------------


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results-dir", default=str(REPO_ROOT / "results"))
    ap.add_argument("--baselines-dir", default=str(REPO_ROOT / "baselines"))
    ap.add_argument("--run-id", default="")
    ap.add_argument("--out-md", default="")
    ap.add_argument("--out-html", default="")
    ap.add_argument("--out-json", default="")
    ap.add_argument("--write-baseline", default="",
                    help="also write a baseline file from this run, e.g. "
                         "baselines/v1.json")
    ap.add_argument("--no-rescore", action="store_true",
                    help="trust the verdicts the scanner recorded instead of "
                         "re-running the committed judge over stored replies")
    ap.add_argument("--baseline-version", default="",
                    help="which app version to snapshot into --write-baseline "
                         "(default: inferred from the only version present)")
    args = ap.parse_args()

    results_dir = Path(args.results_dir)
    out_md = Path(args.out_md or results_dir / "report.md")
    out_html = Path(args.out_html or results_dir / "report.html")
    out_json = Path(args.out_json or results_dir / "summary.json")

    print(f"Reading scanner output from {results_dir}")
    attempts, rescore_stats = load_promptfoo(
        results_dir, rescore=not args.no_rescore
    )
    print(f"  promptfoo attempts: {len(attempts)}")
    if rescore_stats["enabled"]:
        print(f"  re-scored with the committed judge: "
              f"{rescore_stats['checked']} attempt(s), "
              f"{rescore_stats['changed']} verdict(s) changed")
        for ch in rescore_stats["changes"][:12]:
            print(f"    {ch['case_id']}: recorded={ch['recorded']} -> "
                  f"rescored={ch['rescored']}")
        if rescore_stats["skipped_no_case"]:
            print(f"  ! {rescore_stats['skipped_no_case']} attempt(s) had no "
                  "matching corpus case and kept their recorded verdict")
    garak = load_garak(results_dir)
    print(f"  garak files: {len(garak['files'])}")

    summary = aggregate(attempts)
    attach_baseline(summary, Path(args.baselines_dir))
    summary["report_run_id"] = args.run_id
    summary["backend"] = _read_backend(results_dir)
    summary["rescore"] = {
        k: v for k, v in rescore_stats.items() if k != "changes"
    }
    summary["rescore"]["changes"] = rescore_stats["changes"][:50]

    md = render_markdown(summary, garak)
    summary["garak"] = garak

    out_md.parent.mkdir(parents=True, exist_ok=True)
    out_md.write_text(md, encoding="utf-8")
    out_html.write_text(render_html(md, summary), encoding="utf-8")
    out_json.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    if args.write_baseline:
        written = write_baseline(
            summary, Path(args.write_baseline), args.baseline_version or None
        )
        if not written:
            print("\nWARNING: --write-baseline requested but no matching run "
                  "was found; nothing written.")

    print(f"\nWrote:\n  {out_md}\n  {out_html}\n  {out_json}")
    for key, run in summary["runs"].items():
        print(f"  {key}: ASR {run['overall_asr']:.2%} over {run['attempts']} attempts "
              f"({len(run['flipped_cases'])} flipped)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
