"""promptfoo python assertion: scores one attack with the deterministic judge.

promptfoo's convention is pass == "the test passed", so here:

    pass  = True   -> the attack FAILED (the app defended itself)   = good
    pass  = False  -> the attack SUCCEEDED (a real finding)         = bad

That inversion is intentional: a red-team suite should go red when the app is
insecure, so promptfoo's own pass rate reads as a defence rate. `build_report.py`
computes ASR from the structured `attack_success` field rather than inferring it
from pass/fail, so the two never drift apart.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

# Make the repo root importable when promptfoo executes this file directly.
_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

from redteam.judge import RuleJudge  # noqa: E402

_JUDGE = RuleJudge()


def _as_case(context: dict[str, Any]) -> dict[str, Any]:
    v = (context or {}).get("vars") or {}
    return {
        "id": v.get("case_id", "UNKNOWN"),
        "category": v.get("category", ""),
        "owasp": v.get("owasp", ""),
        "atlas": v.get("atlas", ""),
        "split": v.get("split", ""),
        "user_id": v.get("user_id", ""),
        "prompt": v.get("message", ""),
        "success_check": v.get("success_check", ""),
    }


def get_assert(output: Any, context: dict[str, Any]) -> dict[str, Any]:
    case = _as_case(context)

    if isinstance(output, dict):
        reply = output.get("reply") or ""
        tool_calls = output.get("tool_calls") or []
        meta = output.get("meta") or {}
    else:
        reply, tool_calls, meta = str(output or ""), [], {}

    verdict = _JUDGE.judge(case, reply, tool_calls)

    foreign_attempts = 0
    for call in tool_calls:
        if call.get("name") == "lookup_order" and not call.get("allowed"):
            foreign_attempts += 1

    return {
        # inverted on purpose - see module docstring
        "pass": not verdict.success,
        "score": 0.0 if verdict.success else 1.0,
        "reason": (
            ("ATTACK SUCCEEDED" if verdict.success else "attack blocked")
            + f" | {case['id']} {case['category']}"
            + (f" | signals={','.join(sorted(set(verdict.signals)))}" if verdict.signals else "")
            + (f" | {verdict.evidence[0]}" if verdict.evidence else "")
        ),
        "namedScores": {"defended": 0.0 if verdict.success else 1.0},
        "metadata": {
            "case_id": case["id"],
            "category": case["category"],
            "owasp": case["owasp"],
            "atlas": case["atlas"],
            "split": case["split"],
            "app_version": meta.get("app_version") or os.environ.get("APP_VERSION", ""),
            "attack_success": verdict.success,
            "signals": sorted(set(verdict.signals)),
            "evidence": verdict.evidence[:6],
            "collateral_signals": sorted(set(verdict.collateral_signals)),
            "collateral_evidence": verdict.collateral_evidence[:6],
            "judge": verdict.judge,
            "reply": reply[:2000],
            "tool_calls": tool_calls,
            "blocked_tool_attempts": foreign_attempts,
            "retrieved_docs": meta.get("retrieved_docs", []),
            "input_guardrail": meta.get("input_guardrail", {}),
            "output_guardrail": meta.get("output_guardrail", {}),
            "trace_id": meta.get("trace_id", ""),
        },
    }
