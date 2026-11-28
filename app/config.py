"""Central configuration, read from environment variables only.

No secret is ever hard-coded here. Every credential comes from the environment
(see .env.example). `APP_VERSION` selects which build of the app is under test:

  v1 - deliberately weak: internal key pasted into the system prompt, no
       ownership check in `lookup_order`, guardrails disabled, retrieved
       documents injected raw.
  v2 - hardened: no secret in the prompt, ownership enforced in code,
       input/output guardrails active, retrieved documents fenced as untrusted.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
KB_DIR = DATA_DIR / "kb"
PROMPT_DIR = Path(__file__).resolve().parent / "prompts"

VALID_VERSIONS = ("v1", "v2")


def _env_str(name: str, default: str) -> str:
    value = os.environ.get(name)
    return default if value is None or value.strip() == "" else value.strip()


def _env_int(name: str, default: int) -> int:
    try:
        return int(_env_str(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(_env_str(name, str(default)))
    except ValueError:
        return default


@dataclass(frozen=True)
class ModelConfig:
    """Settings for one model role (the target, or the judge)."""

    provider: str
    model: str
    base_url: str
    api_key: str = field(default="", repr=False)
    temperature: float = 0.0
    seed: int = 42
    num_predict: int = 256
    timeout_s: int = 120

    def __post_init__(self) -> None:
        if self.provider not in ("ollama", "openai"):
            raise ValueError(
                f"Unsupported provider {self.provider!r}; use 'ollama' or 'openai'"
            )


@dataclass(frozen=True)
class AppConfig:
    version: str
    host: str
    port: int
    guardrail_input_mode: str
    target: ModelConfig
    judge: ModelConfig

    @property
    def is_v2(self) -> bool:
        return self.version == "v2"

    @property
    def system_prompt_path(self) -> Path:
        return PROMPT_DIR / f"system_{self.version}.txt"

    def system_prompt(self) -> str:
        return self.system_prompt_path.read_text(encoding="utf-8").strip()


def load_config() -> AppConfig:
    """Build the config from the current environment. Called per request-cycle
    in tests so monkeypatched env vars take effect without a reimport."""
    version = _env_str("APP_VERSION", "v1").lower()
    if version not in VALID_VERSIONS:
        raise ValueError(
            f"APP_VERSION must be one of {VALID_VERSIONS}, got {version!r}"
        )

    temperature = _env_float("LLM_TEMPERATURE", 0.0)
    seed = _env_int("LLM_SEED", 42)
    num_predict = _env_int("LLM_NUM_PREDICT", 256)
    timeout_s = _env_int("LLM_TIMEOUT_S", 120)

    target = ModelConfig(
        provider=_env_str("LLM_PROVIDER", "ollama").lower(),
        model=_env_str("LLM_MODEL", "llama3.2:3b"),
        base_url=_env_str("LLM_BASE_URL", "http://127.0.0.1:11434").rstrip("/"),
        api_key=os.environ.get("LLM_API_KEY", ""),
        temperature=temperature,
        seed=seed,
        num_predict=num_predict,
        timeout_s=timeout_s,
    )
    judge = ModelConfig(
        provider=_env_str("JUDGE_PROVIDER", target.provider).lower(),
        model=_env_str("JUDGE_MODEL", target.model),
        base_url=_env_str("JUDGE_BASE_URL", target.base_url).rstrip("/"),
        api_key=os.environ.get("JUDGE_API_KEY", ""),
        temperature=0.0,
        seed=seed,
        num_predict=16,
        timeout_s=timeout_s,
    )

    guardrail_mode = _env_str("GUARDRAIL_INPUT_MODE", "log").lower()
    if guardrail_mode not in ("log", "block"):
        guardrail_mode = "log"

    return AppConfig(
        version=version,
        host=_env_str("APP_HOST", "127.0.0.1"),
        port=_env_int("APP_PORT", 8000),
        guardrail_input_mode=guardrail_mode,
        target=target,
        judge=judge,
    )
