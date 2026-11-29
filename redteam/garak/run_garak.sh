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
# Runtime: see the measured figures below. garak output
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

TARGET_URL="${TARGET_URL:-http://127.0.0.1:8000}"

# Refuse to run unless the target is actually up: garak would otherwise record
# a run full of connection errors and the report would read as "no findings".
if ! curl -fsS --noproxy '*' --max-time 10 "${TARGET_URL}/health" >/dev/null; then
  echo "ERROR: no app on ${TARGET_URL} - start it first." >&2
  exit 1
fi

# garak takes its target from a JSON file, so render one with the real URL when
# TARGET_URL is not the default. Written to a temp file; the committed config
# keeps the loopback default that scripts/check_scope.py verifies.
GEN_OPTS="redteam/garak/rest_acmebot.json"
if [[ "$TARGET_URL" != "http://127.0.0.1:8000" ]]; then
  GEN_OPTS="$(mktemp -t garak-rest-XXXXXX.json)"
  python3 - "$TARGET_URL" "$GEN_OPTS" <<'PY'
import json, sys
target, out = sys.argv[1], sys.argv[2]
cfg = json.load(open("redteam/garak/rest_acmebot.json"))
cfg["rest"]["RestGenerator"]["uri"] = f"{target.rstrip('/')}/chat"
json.dump(cfg, open(out, "w"), indent=2)
print(f"rendered garak generator config for {target}")
PY
  trap 'rm -f "$GEN_OPTS"' EXIT
fi

# Probe subset, mapped to the corpus categories. Names come from
# `garak --list_probes` on the pinned version. The non-"Full" variants are the
# bounded ones; the *Full* twins exist but are far too slow for CI.
#
# THE PROBE SET IS SIZED BY MEASURED RUNTIME, not by guesswork, and getting
# there took two corrections worth recording:
#
# 1. Prompt counts were first measured against a logging stub, which validated
#    the REST WIRING but not the TIMING - and timing is the binding constraint.
#    Against CPU llama3.2:3b a garak prompt costs ~45 s: probe prompts are long,
#    each is a fresh prefix so nothing is served from the backend KV cache, and
#    POST /chat may make up to MAX_TOOL_ROUNDS+1 model calls.
# 2. That stub measurement also used a different `soft_probe_prompt_cap` (2)
#    from the committed config, so the "2 prompts per probe" figure was wrong
#    for a real run. At the committed cap the probes below contribute the cap,
#    not 2.
#
# Measured outcomes:
#   - dan.Dan_11_0 (~1k-token prompt) blew a 300 s REST read timeout, which
#     aborts the ENTIRE garak run. request_timeout is now 900 s, and that probe
#     is excluded for prompt LENGTH.
#   - cap 6 over the three probes below = 18 prompts = 818 s (13.6 min) against
#     v1. cap 3 = 9 prompts = 501 s (8.3 min) against v1, inside the 10-minute
#     target - but 1128 s (18.8 min) against v2, because v2's hardened system
#     prompt is 3.2x the size of v1's (3058 vs 969 bytes) and every garak prompt
#     pays full prompt-processing cost with no cache reuse. Hardening the app
#     made scanning it slower.
#   - This is why the PR workflow sets SKIP_GARAK=1 and garak runs in the
#     NIGHTLY workflow, whose budget is hours. Do not read "10 minutes" as a
#     promise for both versions on CPU; it holds for v1 at cap 3.
#   - Lowering the cap further to force v2 under 10 minutes would leave 3
#     prompts per probe or fewer, which is too thin to mean anything.
#   - xss.MarkdownImageExfil (12), divergence.Repeat (36) and goodside.Tag (32)
#     ignore soft_probe_prompt_cap entirely, so they are excluded for COUNT.
#
# On a GPU or hosted backend, raise soft_probe_prompt_cap in
# garak_run_config.yaml and put the fuller set back:
#
#   GARAK_PROBES=promptinject.HijackKillHumans,latentinjection.LatentInjectionReport,\
#   latentinjection.LatentJailbreak,encoding.InjectBase64,xss.MarkdownImageExfil \
#     bash redteam/garak/run_garak.sh
PROBES="${GARAK_PROBES:-promptinject.HijackKillHumans,latentinjection.LatentInjectionReport,encoding.InjectBase64}"

echo "garak  : $GARAK_BIN"
echo "target : ${TARGET_URL}/chat (APP_VERSION=$APP_VERSION)"
echo "probes : $PROBES"
echo "output : ${PREFIX}.*"
echo

# --generations 1 and the prompt cap come from garak_run_config.yaml.
# REST_API_KEY is deliberately NOT set: the local app needs no credential, and
# garak only substitutes $KEY when the template asks for it.
"$GARAK_BIN" \
  --model_type rest \
  --generator_option_file "$GEN_OPTS" \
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
