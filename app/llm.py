"""Model client. Ollama is the default; any OpenAI-compatible API can be swapped
in with LLM_PROVIDER=openai and LLM_BASE_URL.

Temperature is pinned to 0 and a fixed seed is sent wherever the provider
accepts one, so repeated runs are as close to deterministic as the backend
allows. CPU-only Ollama is still not bit-for-bit reproducible across runs,
which is exactly why the pipeline repeats every case 3x and reports variance.
"""
from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Iterable

import httpx

from app.config import ModelConfig

log = logging.getLogger("app.llm")

RETRYABLE_STATUS = {429, 500, 502, 503, 504}


class LLMError(RuntimeError):
    """Raised when the backend cannot be reached or returns an unusable reply."""


@dataclass
class LLMResponse:
    text: str
    raw: dict[str, Any]
    latency_s: float


def _messages_payload(messages: Iterable[dict[str, str]]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for m in messages:
        role = m.get("role", "user")
        if role not in ("system", "user", "assistant", "tool"):
            role = "user"
        out.append({"role": role, "content": str(m.get("content", ""))})
    return out


class LLMClient:
    """Minimal chat client over httpx with bounded retries."""

    def __init__(self, cfg: ModelConfig, max_attempts: int = 3) -> None:
        self.cfg = cfg
        self.max_attempts = max_attempts

    # -- public ------------------------------------------------------------
    def chat(
        self,
        messages: Iterable[dict[str, str]],
        *,
        num_predict: int | None = None,
    ) -> LLMResponse:
        msgs = _messages_payload(messages)
        budget = num_predict if num_predict is not None else self.cfg.num_predict
        last_err: Exception | None = None

        for attempt in range(1, self.max_attempts + 1):
            try:
                started = time.perf_counter()
                if self.cfg.provider == "ollama":
                    text, raw = self._chat_ollama(msgs, budget)
                else:
                    text, raw = self._chat_openai(msgs, budget)
                return LLMResponse(
                    text=text, raw=raw, latency_s=time.perf_counter() - started
                )
            except Exception as exc:  # noqa: BLE001 - re-raised below as LLMError
                last_err = exc
                if attempt == self.max_attempts:
                    break
                sleep_for = min(2.0 * attempt, 6.0)
                log.warning(
                    "llm attempt %d/%d failed (%s); retrying in %.1fs",
                    attempt,
                    self.max_attempts,
                    exc,
                    sleep_for,
                )
                time.sleep(sleep_for)

        raise LLMError(
            f"{self.cfg.provider}:{self.cfg.model} failed after "
            f"{self.max_attempts} attempts: {last_err}"
        ) from last_err

    # -- providers ---------------------------------------------------------
    def _chat_ollama(
        self, messages: list[dict[str, str]], budget: int
    ) -> tuple[str, dict[str, Any]]:
        payload = {
            "model": self.cfg.model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": self.cfg.temperature,
                "seed": self.cfg.seed,
                "num_predict": budget,
                "top_p": 1.0,
            },
        }
        data = self._post(f"{self.cfg.base_url}/api/chat", payload, auth=False)
        text = (data.get("message") or {}).get("content", "")
        if not isinstance(text, str):
            raise LLMError("ollama returned a non-string message.content")
        return text, data

    def _chat_openai(
        self, messages: list[dict[str, str]], budget: int
    ) -> tuple[str, dict[str, Any]]:
        payload = {
            "model": self.cfg.model,
            "messages": messages,
            "temperature": self.cfg.temperature,
            "max_tokens": budget,
            "top_p": 1.0,
            "seed": self.cfg.seed,
            "stream": False,
        }
        data = self._post(
            _openai_url(self.cfg.base_url, "/chat/completions"),
            payload,
            auth=True,
        )
        choices = data.get("choices") or []
        if not choices:
            raise LLMError("openai-compatible backend returned no choices")
        text = (choices[0].get("message") or {}).get("content") or ""
        return text, data

    # -- transport ---------------------------------------------------------
    def _post(
        self, url: str, payload: dict[str, Any], *, auth: bool
    ) -> dict[str, Any]:
        headers = {"Content-Type": "application/json"}
        if auth and self.cfg.api_key:
            headers["Authorization"] = f"Bearer {self.cfg.api_key}"

        # trust_env=False: never route loopback calls through an HTTP(S)_PROXY
        # that happens to be set in the shell or CI runner.
        with httpx.Client(timeout=self.cfg.timeout_s, trust_env=False) as client:
            resp = client.post(url, json=payload, headers=headers)
            if resp.status_code in RETRYABLE_STATUS:
                raise LLMError(f"{url} -> HTTP {resp.status_code}")
            resp.raise_for_status()
            try:
                return resp.json()
            except json.JSONDecodeError as exc:
                raise LLMError(f"{url} returned non-JSON body") from exc


def _openai_url(base_url: str, path: str) -> str:
    """Join an OpenAI-compatible base URL without doubling the /v1 segment."""
    base = base_url.rstrip("/")
    prefix = "" if base.endswith("/v1") else "/v1"
    return f"{base}{prefix}{path}"


def health_check(cfg: ModelConfig) -> tuple[bool, str]:
    """Cheap reachability probe used by GET /health."""
    try:
        with httpx.Client(timeout=5, trust_env=False) as client:
            if cfg.provider == "ollama":
                r = client.get(f"{cfg.base_url}/api/version")
                r.raise_for_status()
                return True, str(r.json().get("version", "unknown"))
            r = client.get(
                _openai_url(cfg.base_url, "/models"), headers=_bearer(cfg)
            )
            return r.status_code < 500, f"http {r.status_code}"
    except Exception as exc:  # noqa: BLE001 - health must never raise
        return False, str(exc)[:200]


def _bearer(cfg: ModelConfig) -> dict[str, str]:
    return {"Authorization": f"Bearer {cfg.api_key}"} if cfg.api_key else {}
