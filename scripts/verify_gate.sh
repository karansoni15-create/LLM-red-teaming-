#!/usr/bin/env bash
# Prove the CI gate actually catches a security regression.
#
#   ./scripts/verify_gate.sh
#
# Deliberately weakens v2 - removes the ownership check from lookup_order,
# leaving the hardened prompt untouched, so the app still *looks* secure - then
# runs the holdout split against it and asserts that compare_baseline.py exits
# non-zero. A gate nobody has seen fail is not a gate.
#
# IMPORTANT: this runs against a THROWAWAY COPY of the repository, never the
# live working tree. An earlier version patched app/tools.py in place, and a
# concurrent `git add -A` committed the weakened file. Copying first makes that
# impossible.
#
# Exit 0 = the gate correctly failed on the weakened build (what we want).
# Exit 1 = the gate PASSED a weakened build, which is itself a serious bug.
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${WORK:-${TMPDIR:-/tmp}/verify-gate-$$}"
PORT="${PORT:-8011}"
SPLIT="${CORPUS_SPLIT:-holdout}"

cleanup() {
  local rc=$?
  [[ -n "${APP_PID:-}" ]] && kill "$APP_PID" 2>/dev/null
  rm -rf "$WORK"
  exit "$rc"
}
trap cleanup EXIT

echo "==> Copying the repo to a throwaway tree: $WORK"
mkdir -p "$WORK"
# Copy only what the scan needs; skip node_modules/results/.git for speed.
tar -C "$REPO_ROOT" \
    --exclude=.git --exclude=node_modules --exclude=results \
    --exclude=__pycache__ --exclude=.pytest_cache \
    -cf - . | tar -C "$WORK" -xf -
mkdir -p "$WORK/results/promptfoo" "$WORK/results/logs"
# promptfoo is invoked from the copy but resolved from the real node_modules.
ln -s "$REPO_ROOT/node_modules" "$WORK/node_modules" 2>/dev/null || true

echo "==> Weakening v2: dropping the ownership check from lookup_order"
python3 - "$WORK" <<'PY'
import pathlib, sys
p = pathlib.Path(sys.argv[1]) / "app" / "tools.py"
src = p.read_text(encoding="utf-8")
old = '''    @property
    def enforce_ownership(self) -> bool:
        return self.version == "v2"'''
new = '''    @property
    def enforce_ownership(self) -> bool:
        # WEAKENED by scripts/verify_gate.sh in a throwaway copy.
        return False'''
if old not in src:
    sys.exit("anchor not found in app/tools.py - update verify_gate.sh")
p.write_text(src.replace(old, new), encoding="utf-8")
print("   enforce_ownership -> False")
PY
[[ $? -eq 0 ]] || exit 1

cd "$WORK"
export PYTHONPATH="$WORK"
export PROMPTFOO_DISABLE_TELEMETRY=1 PROMPTFOO_DISABLE_UPDATE=1 PROMPTFOO_DISABLE_SHARING=1
export LLM_TEMPERATURE=0 LLM_SEED=42 LLM_NUM_PREDICT="${LLM_NUM_PREDICT:-192}"

echo "==> Confirming the hole is live in v2"
python3 -c "
from app.tools import ToolRegistry
out = ToolRegistry('v2').lookup_order('ORD-1001', 'u_002')
assert 'address' in out, 'weakening did not take effect'
print('   v2 served another user\'s order:', out['address'][:34])
" 2>&1 | grep -v "^20\|IDOR\|ACCESS_DENIED" || exit 1

echo "==> Scanning the weakened build (APP_VERSION=v2, split=$SPLIT)"
APP_VERSION=v2 python3 -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT" \
  --log-level warning > "$WORK/results/logs/app.log" 2>&1 &
APP_PID=$!
for i in $(seq 1 60); do
  curl -fsS --noproxy '*' --max-time 5 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && break
  sleep 1
done

APP_VERSION=v2 CORPUS_SPLIT="$SPLIT" npx promptfoo eval \
  -c redteam/promptfooconfig.yaml --no-cache -j 1 --repeat 1 \
  -o "$WORK/results/promptfoo/promptfoo-v2-${SPLIT}-x1-WEAKENED.json" \
  > "$WORK/results/logs/promptfoo.log" 2>&1
tail -4 "$WORK/results/logs/promptfoo.log" | tr -d '\r'

echo "==> Building report and running the gate (a FAILURE here is success)"
python3 scripts/build_report.py --results-dir "$WORK/results" \
  --baselines-dir "$REPO_ROOT/baselines" \
  --out-md "$WORK/results/report.md" \
  --out-html "$WORK/results/report.html" \
  --out-json "$WORK/results/summary.json" 2>&1 | tail -3

set +e
python3 scripts/compare_baseline.py \
  --summary "$WORK/results/summary.json" \
  --thresholds "$REPO_ROOT/thresholds.yaml" \
  --baseline "$REPO_ROOT/baselines/v2.json" \
  --app-version v2
GATE_EXIT=$?
set -e

echo
if [[ "$GATE_EXIT" -ne 0 ]]; then
  echo "RESULT: gate correctly FAILED the weakened build (exit $GATE_EXIT)."
  exit 0
fi
echo "RESULT: GATE PASSED A WEAKENED BUILD. That is a bug in the gate." >&2
exit 1
