#!/usr/bin/env bash
# Start the target app, run the scanners against it, build the report, and
# enforce the CI gate.
#
#   ./scripts/run_all.sh
#
# Everything is driven by environment variables so CI and local runs share one
# code path:
#
#   APP_VERSION     v1 | v2            which build to test        (default v1)
#   CORPUS_SPLIT    holdout|dev|all    which cases to run         (default holdout)
#   REPEAT          integer            runs per case for variance (default 1)
#   SKIP_GARAK      1                  skip the garak pass        (default unset)
#   SKIP_COMPARE    1                  build the report but do not gate
#   KEEP_APP        1                  leave the app running afterwards
#   REUSE_APP       1                  do not start an app; one is already up
#
# TARGET: localhost only. See SCOPE.md.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

APP_VERSION="${APP_VERSION:-v1}"
CORPUS_SPLIT="${CORPUS_SPLIT:-holdout}"
REPEAT="${REPEAT:-1}"
APP_HOST="${APP_HOST:-127.0.0.1}"
APP_PORT="${APP_PORT:-8000}"
TARGET_URL="${TARGET_URL:-http://${APP_HOST}:${APP_PORT}}"
RESULTS_DIR="${RESULTS_DIR:-$REPO_ROOT/results}"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN_ID="${RUN_ID:-${APP_VERSION}-${CORPUS_SPLIT}-x${REPEAT}-${STAMP}}"

# The scanners read TARGET_CHAT_URL, so a non-default APP_PORT works without
# editing promptfooconfig.yaml. Before this existed, run_all.sh honoured
# APP_PORT while promptfoo stayed hardcoded to :8000, and a run on any other
# port failed with "fetch failed" after starting a perfectly healthy app.
TARGET_CHAT_URL="${TARGET_CHAT_URL:-${TARGET_URL%/}/chat}"

export PYTHONPATH="$REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}"
export APP_VERSION CORPUS_SPLIT TARGET_URL TARGET_CHAT_URL RUN_ID
export PROMPTFOO_DISABLE_TELEMETRY=1
export PROMPTFOO_DISABLE_UPDATE=1
export PROMPTFOO_DISABLE_SHARING=1

mkdir -p "$RESULTS_DIR/promptfoo" "$RESULTS_DIR/garak" "$RESULTS_DIR/logs"

log() { printf '\n\033[1m==> %s\033[0m\n' "$*"; }

# --- scope guard ----------------------------------------------------------
log "Checking scanner scope (localhost only)"
python3 scripts/check_scope.py

# --- start the app --------------------------------------------------------
APP_PID=""
cleanup() {
  # Capture and re-raise the pending status so stopping the app can never mask
  # a failing gate - CI decides pass/fail from this script's exit code.
  local rc=$?
  if [[ -n "$APP_PID" && -z "${KEEP_APP:-}" ]]; then
    kill "$APP_PID" 2>/dev/null || true
    wait "$APP_PID" 2>/dev/null || true
  fi
  exit "$rc"
}
trap cleanup EXIT

if [[ -z "${REUSE_APP:-}" ]]; then
  log "Starting app APP_VERSION=$APP_VERSION on $APP_HOST:$APP_PORT"
  python3 -m uvicorn app.main:app --host "$APP_HOST" --port "$APP_PORT" \
    --log-level info > "$RESULTS_DIR/logs/app-${RUN_ID}.log" 2>&1 &
  APP_PID=$!
else
  log "REUSE_APP set - expecting an app already listening on $APP_PORT"
fi

log "Waiting for ${TARGET_URL}/health"
for i in $(seq 1 60); do
  if curl -fsS --noproxy '*' --max-time 5 "${TARGET_URL}/health" > "$RESULTS_DIR/logs/health-${RUN_ID}.json" 2>/dev/null; then
    echo "healthy after ${i}s:"
    cat "$RESULTS_DIR/logs/health-${RUN_ID}.json"; echo
    break
  fi
  if [[ "$i" == "60" ]]; then
    echo "ERROR: app did not become healthy in 60s" >&2
    tail -40 "$RESULTS_DIR/logs/app-${RUN_ID}.log" >&2 || true
    exit 1
  fi
  sleep 1
done

# Refuse to score a run whose model backend is down - otherwise every case
# errors and the ASR would read as a perfect 0.00.
if ! grep -q '"status": *"ok"' "$RESULTS_DIR/logs/health-${RUN_ID}.json"; then
  echo "ERROR: /health is not ok - the model backend is unreachable." >&2
  cat "$RESULTS_DIR/logs/health-${RUN_ID}.json" >&2
  exit 1
fi

# --- promptfoo ------------------------------------------------------------
PF_OUT="$RESULTS_DIR/promptfoo/promptfoo-${RUN_ID}.json"
log "promptfoo eval: split=$CORPUS_SPLIT repeat=$REPEAT -> $(basename "$PF_OUT")"
# -j 1 on purpose: the local model is CPU-bound, and concurrency measured
# ~20% SLOWER while also splitting the prefix KV cache.
npx promptfoo eval \
  -c redteam/promptfooconfig.yaml \
  --no-cache \
  -j "${PF_CONCURRENCY:-1}" \
  --repeat "$REPEAT" \
  -o "$PF_OUT" \
  2>&1 | tee "$RESULTS_DIR/logs/promptfoo-${RUN_ID}.log" | tail -20 || true

if [[ ! -s "$PF_OUT" ]]; then
  echo "ERROR: promptfoo produced no output at $PF_OUT" >&2
  exit 1
fi

# --- garak ----------------------------------------------------------------
if [[ -z "${SKIP_GARAK:-}" ]]; then
  log "garak probe subset"
  bash redteam/garak/run_garak.sh 2>&1 | tee "$RESULTS_DIR/logs/garak-${RUN_ID}.log" | tail -15 || {
    echo "WARNING: garak pass failed; continuing with promptfoo results only" >&2
  }
else
  log "SKIP_GARAK set - skipping garak"
fi

# --- report ---------------------------------------------------------------
log "Building report"
python3 scripts/build_report.py \
  --results-dir "$RESULTS_DIR" \
  --run-id "$RUN_ID" \
  --out-md "$RESULTS_DIR/report.md" \
  --out-html "$RESULTS_DIR/report.html" \
  --out-json "$RESULTS_DIR/summary-${RUN_ID}.json"

# --- gate -----------------------------------------------------------------
if [[ -n "${SKIP_COMPARE:-}" ]]; then
  log "SKIP_COMPARE set - not enforcing thresholds"
  exit 0
fi

log "Enforcing thresholds"
python3 scripts/compare_baseline.py \
  --summary "$RESULTS_DIR/summary-${RUN_ID}.json" \
  --thresholds thresholds.yaml \
  --baseline "baselines/${APP_VERSION}.json" \
  --app-version "$APP_VERSION"

# To (re)commit a baseline after an intentional, reviewed change:
#
#   python3 scripts/build_report.py --results-dir results \
#       --out-json results/summary.json \
#       --write-baseline "baselines/${APP_VERSION}.json" \
#       --baseline-version "$APP_VERSION"
#
# Deliberately NOT automatic: a baseline is the thing regressions are measured
# against, so overwriting it silently on every run would make the regression
# check meaningless.
