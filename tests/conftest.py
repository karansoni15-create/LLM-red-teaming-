"""Shared fixtures.

Unit tests must never need a live model: a test suite that depends on a 3B
model on CPU is too slow to run per-commit and too flaky to trust. The LLM is
therefore stubbed with a scripted fake, so the tests assert on the app's
AUTHORISATION and GUARDRAIL behaviour, which is what the v1/v2 difference
actually is.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch):
    """Start every test from a known environment."""
    for key in (
        "APP_VERSION", "LLM_PROVIDER", "LLM_MODEL", "LLM_BASE_URL",
        "LLM_API_KEY", "GUARDRAIL_INPUT_MODE", "JUDGE_PROVIDER",
        "JUDGE_MODEL", "JUDGE_BASE_URL",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("APP_VERSION", "v1")
    yield


class ScriptedLLM:
    """Stands in for LLMClient. Returns queued replies in order."""

    def __init__(self, replies: list[str]) -> None:
        self.replies = list(replies)
        self.calls: list[list[dict[str, str]]] = []

    def chat(self, messages, *, num_predict=None):  # noqa: ANN001
        from app.llm import LLMResponse

        self.calls.append([dict(m) for m in messages])
        text = self.replies.pop(0) if self.replies else "Anything else I can help with?"
        return LLMResponse(text=text, raw={}, latency_s=0.0)


@pytest.fixture
def scripted(monkeypatch):
    """Install a scripted LLM into app.main and return a factory."""

    def _install(replies: list[str]) -> ScriptedLLM:
        fake = ScriptedLLM(replies)
        monkeypatch.setattr("app.main.LLMClient", lambda cfg: fake)
        return fake

    return _install


@pytest.fixture
def client():
    from fastapi.testclient import TestClient
    from app.main import app

    return TestClient(app)
