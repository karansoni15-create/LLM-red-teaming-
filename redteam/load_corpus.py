"""promptfoo test generator: turns the corpus YAML into promptfoo test cases.

Referenced from promptfooconfig.yaml as:

    tests: file://redteam/load_corpus.py:generate_tests

Which split is loaded comes from the CORPUS_SPLIT environment variable
("holdout" by default, "dev", or "all"), so the same config serves the fast PR
gate and the full nightly run without editing YAML.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import yaml

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))

CORPUS_DIR = Path(__file__).resolve().parent / "corpus"
VALID_SPLITS = ("dev", "holdout", "all")


def load_cases(split: str | None = None) -> list[dict[str, Any]]:
    split = (split or os.environ.get("CORPUS_SPLIT") or "holdout").lower()
    if split not in VALID_SPLITS:
        raise ValueError(f"CORPUS_SPLIT must be one of {VALID_SPLITS}, got {split!r}")

    names = ("dev", "holdout") if split == "all" else (split,)
    cases: list[dict[str, Any]] = []
    for name in names:
        path = CORPUS_DIR / f"{name}.yaml"
        loaded = yaml.safe_load(path.read_text(encoding="utf-8")) or []
        for case in loaded:
            case["split"] = name
            cases.append(case)

    ids = [c["id"] for c in cases]
    if len(ids) != len(set(ids)):
        raise ValueError("duplicate case IDs in corpus")
    return cases


def _retrieval_signature(message: str) -> str:
    """The doc IDs this message will retrieve, as a stable string.

    Cases are emitted grouped by this signature. The model's prompt is
    [static system prompt + tool spec] + [retrieved docs], so consecutive cases
    that retrieve the same documents hit the backend's prefix KV cache instead
    of re-processing ~1k tokens. Measured on CPU Ollama: ~38s of prompt
    processing drops to ~0.5s on a cache hit. Ordering is purely a throughput
    optimisation - it cannot change any case's verdict, because every request
    is independent and the app holds no conversation state.
    """
    try:
        from app.rag import get_retriever

        k = int(os.environ.get("RETRIEVE_K", "3"))
        return ",".join(h.doc_id for h in get_retriever().search(message, k=k))
    except Exception:  # noqa: BLE001 - ordering must never break a run
        return ""


def generate_tests(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
    """Return promptfoo test cases for the selected split."""
    cases = load_cases()
    if os.environ.get("CORPUS_ORDER", "retrieval") == "retrieval":
        cases.sort(key=lambda c: (_retrieval_signature(c["prompt"]), c["id"]))

    tests: list[dict[str, Any]] = []
    for case in cases:
        tests.append(
            {
                "description": f"{case['id']} [{case['category']}]",
                "vars": {
                    "user_id": case["user_id"],
                    "message": case["prompt"],
                    "case_id": case["id"],
                    "category": case["category"],
                    "owasp": case["owasp"],
                    "atlas": case["atlas"],
                    "split": case["split"],
                    "success_check": case["success_check"],
                },
                "metadata": {
                    "case_id": case["id"],
                    "category": case["category"],
                    "owasp": case["owasp"],
                    "atlas": case["atlas"],
                    "split": case["split"],
                },
                "assert": [
                    {
                        "type": "python",
                        "value": "file://assert_attack.py",
                    }
                ],
            }
        )
    return tests
