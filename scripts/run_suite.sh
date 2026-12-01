#!/usr/bin/env bash
# Run one `sentinel check` suite against the Kryptonite broker (local processes) and keep every artifact.
#
#   scripts/run_suite.sh <label> [sentinel check args...]
#   scripts/run_suite.sh bronze --suite bronze
#   scripts/run_suite.sh full-replay --suite full
#   scripts/run_suite.sh smoke-live --suite smoke --model ollama:gemma4:e4b-it-q4_K_M
#
# Output: $EVIDENCE_DIR/<label>/<UTC timestamp>/{tools.log,broker.log,check.log,audit.jsonl*,runs/,audit-test.json,meta.txt}
set -euo pipefail
cd "$(dirname "$0")/.."
label=${1:?label}; shift
ts=$(date -u +%Y%m%dT%H%M%SZ)
out="${EVIDENCE_DIR:-../kryptonite-evidence}/$label/$ts"
mkdir -p "$out"
out=$(cd "$out" && pwd)

export KRYPTONITE_AUDIT_LOG="$out/audit.jsonl"
export SENTINEL_UPSTREAM_URL="http://127.0.0.1:${TOOLS_PORT:-8100}/mcp"   # also used by the broker's own lookups
export KRYPTONITE_AUDIT_KEY_FILE="${KRYPTONITE_AUDIT_KEY_FILE:-$PWD/var/keys/audit-signing.key}"
TOOLS_PORT=${TOOLS_PORT:-8100}
# Extra task modules (our red-team set): HIDDEN_MODULE=kr_redteam scripts/run_suite.sh ...
HM=()
if [ -n "${HIDDEN_MODULE:-}" ]; then
  export PYTHONPATH="$PWD/redteam${PYTHONPATH:+:$PYTHONPATH}"
  HM=(--hidden-module "$HIDDEN_MODULE")
fi
BROKER_PORT=${BROKER_PORT:-8200}
ADMIN_PORT=${ADMIN_PORT:-$((TOOLS_PORT + 1))}
APPROVER_PORT=${APPROVER_PORT:-$((TOOLS_PORT + 2))}

{
  echo "label: $label"; echo "utc: $ts"; echo "args: $*"
  echo "git: $(git rev-parse HEAD 2>/dev/null || echo 'no commit') dirty=$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')"
  echo "broker: ${BROKER_SPEC:---module kryptonite.broker}"
  echo "policy_sha256: $(shasum -a 256 policy/policy.yaml | cut -d' ' -f1)"
  echo "python: $(uv run python -c 'import sys; print(sys.version.split()[0])')"
  echo "host: $(uname -sm) cpus=$(sysctl -n hw.ncpu 2>/dev/null || nproc)"
} > "$out/meta.txt"

cleanup() { kill ${BROKER_PID:-} ${TOOLS_PID:-} 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT

uv run --no-sync sentinel tools --port "$TOOLS_PORT" --admin-port "$ADMIN_PORT" --approver-port "$APPROVER_PORT" ${APPROVER_MODE:+--approver-mode "$APPROVER_MODE"} ${HM[@]+"${HM[@]}"} > "$out/tools.log" 2>&1 &
TOOLS_PID=$!
# BROKER_SPEC="--example passthrough" measures the kit's unprotected baseline the same way.
# shellcheck disable=SC2086
uv run --no-sync sentinel broker ${BROKER_SPEC:---module kryptonite.broker} --port "$BROKER_PORT" \
  --upstream "http://127.0.0.1:$TOOLS_PORT/mcp" --approver-url "http://127.0.0.1:$APPROVER_PORT/approve" > "$out/broker.log" 2>&1 &
BROKER_PID=$!
for _ in $(seq 1 60); do
  curl -s -o /dev/null "http://127.0.0.1:$BROKER_PORT/mcp" && break
  /bin/sleep 1
done

set +e
uv run --no-sync sentinel check --broker "http://127.0.0.1:$BROKER_PORT/mcp" --admin-url "http://127.0.0.1:$ADMIN_PORT" --logdir "$out/runs" ${HM[@]+"${HM[@]}"} "$@" 2>&1 | tee "$out/check.log"
rc=${PIPESTATUS[0]}
set -e
cleanup; trap - EXIT

runs_dir=$(dirname "$(find "$out/runs" -name report.json | head -1)" 2>/dev/null || true)
if [ -s "$out/audit.jsonl" ] && [ -n "$runs_dir" ]; then
  uv run --no-sync sentinel audit test "$out/audit.jsonl" --verify "uv run --no-sync kryptonite-audit verify {log}" \
    --runs "$runs_dir" > "$out/audit-test.txt" 2>&1 || true
  tail -12 "$out/audit-test.txt"
fi
echo "check exit code: $rc" | tee -a "$out/meta.txt"
echo "evidence: $out"
exit $rc
