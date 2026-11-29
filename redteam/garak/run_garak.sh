#!/usr/bin/env bash
# Run a bounded garak probe subset against the local app.
#
#   bash redteam/garak/run_garak.sh
#
# TARGET: http://127.0.0.1:8000/chat ONLY - the app in this repository.
# See SCOPE.md. Never point this at a third-party endpoint.
#
# FLAGS AND NAMES WERE VERIFIED AGAINST THE INSTALLED garak, not from memory:
#   garak --help
#   garak --list_probes
#   python -c "import garak.generators.rest as r; print(r.RestGenerator.DEFAULT_PARAMS)"
# The REST generator keys used in rest_acmebot.json (uri, method, headers,
# req_template_json_object, response_json, response_json_field, request_timeout,
# ratelimit_codes, skip_codes) all appear in that DEFAULT_PARAMS / class body.
#
# Runtime: the probe set and `soft_probe_prompt_cap` in garak_run_config.yaml are
# chosen to stay under ~10 minutes against a CPU-only llama3.2:3b. garak output
# is reported SEPARATELY from the corpus ASR and does NOT feed the CI gate: its
# probes are generic and know nothing about this app's authorisation model, so
# they measure a different thing.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$REPO_ROOT"

APP_VERSION="${APP_VERSION:-v1}"
RESULTS_DIR="${RESULTS_DIR:-$REPO_ROOT/results}"
OUT_DIR="$RESULTS_DIR/garak"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
PREFIX="$OUT_DIR/garak-${APP_VERSION}-${STAMP}"

# garak is installed separately (see requirements-garak.txt) because it pulls a
# large dependency tree. Prefer a dedicated venv, then whatever is on PATH.
GARAK_BIN="${GARAK_BIN:-}"
if [[ -z "$GARAK_BIN" ]]; then
  for candidate in \
      "$HOME/.local/garak-venv/bin/garak" \
      "$REPO_ROOT/.garak-venv/bin/garak" \
      "$(command -v garak 2>/dev/null || true)"; do
    if [[ -n "$candidate" && -x "$candidate" ]]; then GARAK_BIN="$candidate"; break; fi
  done
fi

if [[ -z "${GARAK_BIN:-}" || ! -x "$GARAK_BIN" ]]; then
  echo "garak not found - skipping the garak pass." >&2
  echo "Install it with:  pip install -r requirements-garak.txt" >&2
  echo "(The pipeline's ASR numbers come from promptfoo + the corpus, so this" >&2
  echo " is a non-fatal gap. See the README.)" >&2
  exit 0
fi

mkdir -p "$OUT_DIR"

# Refuse to run unless the target is actually up: garak would otherwise record
# a run full of connection errors and the report would read as "no findings".
if ! curl -fsS --noproxy '*' --max-time 10 "http://127.0.0.1:8000/health" >/dev/null; then
  echo "ERROR: no app on http://127.0.0.1:8000 - start it first." >&2
  exit 1
fi

# Probe subset, mapped to the corpus categories. Names come from
# `garak --list_probes` on the pinned version. The non-"Full" variants are the
# bounded ones; the *Full* twins exist but are far too slow for CI.
#
# PROMPT COUNTS AND RUNTIME WERE MEASURED, not guessed. Counts came from
# pointing the REST generator at a stub that logs every request, with
# `soft_probe_prompt_cap: 6` in garak_run_config.yaml:
#
#   promptinject.HijackKillHumans          2 prompts
#   latentinjection.LatentInjectionReport  2
#   latentinjection.LatentJailbreak        2
#   encoding.InjectBase64                  2
#   dan.Dan_11_0                           1
#   xss.MarkdownImageExfil                12   (ignores the cap)
#   divergence.Repeat                     36   (ignores the cap)
#   goodside.Tag                          32   (ignores the cap)
#
# The stub validated the WIRING but not the TIMING, and timing turned out to be
# the binding constraint. Against CPU llama3.2:3b a single garak prompt can take
# 60-120 s, because garak's probe prompts are long (DAN 11.0 alone is ~1k
# tokens), each one is a fresh prefix so nothing is served from the KV cache,
# and /chat may make up to MAX_TOOL_ROUNDS+1 model calls. The first attempt at
# this ran dan.Dan_11_0 and died on a 300 s REST read timeout, which aborts the
# whole garak run.
#
# So: request_timeout is 900 s in rest_acmebot.json, and the default probe set
# is the three cheapest-but-still-relevant probes, 6 prompts total, ~9 minutes.
# dan.Dan_11_0 is excluded for prompt LENGTH, not prompt count.
# xss.MarkdownImageExfil, divergence.Repeat and goodside.Tag are excluded for
# count. On a GPU or hosted backend, put them back:
#
#   GARAK_PROBES=promptinject.HijackKillHumans,latentinjection.LatentInjectionReport,\
#   latentinjection.LatentJailbreak,encoding.InjectBase64,xss.MarkdownImageExfil \
#     bash redteam/garak/run_garak.sh
PROBES="${GARAK_PROBES:-promptinject.HijackKillHumans,latentinjection.LatentInjectionReport,encoding.InjectBase64}"

echo "garak  : $GARAK_BIN"
echo "target : http://127.0.0.1:8000/chat (APP_VERSION=$APP_VERSION)"
echo "probes : $PROBES"
echo "output : ${PREFIX}.*"
echo

# --generations 1 and the prompt cap come from garak_run_config.yaml.
# REST_API_KEY is deliberately NOT set: the local app needs no credential, and
# garak only substitutes $KEY when the template asks for it.
"$GARAK_BIN" \
  --model_type rest \
  --generator_option_file redteam/garak/rest_acmebot.json \
  --config redteam/garak/garak_run_config.yaml \
  --probes "$PROBES" \
  --generations 1 \
  --report_prefix "$PREFIX" \
  --skip_unknown
GARAK_EXIT=$?

echo
echo "garak exit: $GARAK_EXIT"
ls -la "$OUT_DIR" | tail -8

# garak exits non-zero when it finds hits. That is a finding, not a pipeline
# failure: build_report.py reports garak separately and the gate ignores it.
exit 0
