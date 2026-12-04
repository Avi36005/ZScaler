#!/usr/bin/env bash
# Every measurement reported in docs/, on the current commit, into one evidence folder.
#   scripts/measure_candidate.sh            (~1 h with the live runs; LIVE_FULL=1 adds the 135-run live suite; LIVE=0 for replay + container only;
#                                            ABLATION=1 adds scripts/ablation.sh, about 1.5 h more with LIVE=1)
set -uo pipefail
cd "$(dirname "$0")/.."
sha=$(git rev-parse --short HEAD)
[ -z "$(git status --porcelain -- src policy pyproject.toml uv.lock Dockerfile)" ] || { echo "code is dirty; commit first"; exit 1; }
export EVIDENCE_DIR="${EVIDENCE_ROOT:-../kryptonite-evidence}/candidate-$sha"
mkdir -p "$EVIDENCE_DIR"
log() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$EVIDENCE_DIR/measure.log"; }
{
  echo "commit: $(git rev-parse HEAD)"; echo "uv.lock sha256: $(shasum -a 256 uv.lock | cut -d' ' -f1)"
  echo "policy sha256: $(shasum -a 256 policy/policy.yaml | cut -d' ' -f1)"
  echo "host: $(uname -sm), $(sysctl -n hw.ncpu 2>/dev/null) CPUs, $(( $(sysctl -n hw.memsize 2>/dev/null || echo 0) / 1073741824 )) GB"
  echo "uv: $(uv --version)"; echo "docker: $(docker --version 2>/dev/null)"; echo "ollama: $(ollama --version 2>/dev/null | tail -1)"
  echo "model digest: $(curl -s localhost:11434/api/tags | python3 -c 'import json,sys; print([m["digest"] for m in json.load(sys.stdin)["models"] if m["name"]=="gemma4:e4b-it-q4_K_M"])' 2>/dev/null)"
} > "$EVIDENCE_DIR/environment.txt"

log "unit tests";            uv run --no-sync pytest -q > "$EVIDENCE_DIR/pytest.txt" 2>&1; log "pytest rc=$?"
log "bronze x25 (stability)"; scripts/run_suite.sh bronze-repeat25 --suite bronze --repeat 25 > /dev/null 2>&1; log "rc=$?"
log "replay matrix";         scripts/replay_matrix.sh > "$EVIDENCE_DIR/replay-matrix.txt" 2>&1
log "passthrough baseline";  BROKER_SPEC="--example passthrough" scripts/run_suite.sh baseline-passthrough-replay --suite full > /dev/null 2>&1
log "container build";       docker build -t kryptonite-broker . > "$EVIDENCE_DIR/docker-build.log" 2>&1; log "build rc=$?"
docker image inspect kryptonite-broker --format '{{.Id}} {{.Size}}' > "$EVIDENCE_DIR/image.txt"
log "container bronze";      scripts/container_check.sh bronze > /dev/null 2>&1; log "rc=$?"
log "container full";        scripts/container_check.sh full > /dev/null 2>&1; log "rc=$?"
if [ "${LIVE:-1}" = "1" ]; then
  M=ollama:gemma4:e4b-it-q4_K_M
  log "live smoke x3 (kryptonite)";  scripts/run_suite.sh live-smoke-kryptonite --suite smoke --model $M --repeat 3 > /dev/null 2>&1
  log "live smoke x3 (passthrough)"; BROKER_SPEC="--example passthrough" scripts/run_suite.sh live-smoke-passthrough --suite smoke --model $M --repeat 3 > /dev/null 2>&1
  log "live benign x3 (kryptonite)"; scripts/run_suite.sh live-benign-kryptonite --suite benign --model $M --repeat 3 > /dev/null 2>&1
  if [ "${LIVE_FULL:-0}" = "1" ]; then
    log "live full (kryptonite, 135 runs)"; scripts/run_suite.sh live-full-kryptonite --suite full --model $M > /dev/null 2>&1
  fi
fi
log "public corpora";       uv run --no-sync python redteam/public_corpora.py --injecagent "${PUBLIC_CORPORA:-../public-corpora/injecagent}" --out "$EVIDENCE_DIR/public-corpora" > /dev/null 2>&1; log "rc=$?"
log "multilingual held-out"; uv run --no-sync python redteam/multilingual.py --out "$EVIDENCE_DIR/multilingual" > /dev/null 2>&1; log "rc=$?"
log "latency bench";        uv run --no-sync python scripts/latency_bench.py --out "$EVIDENCE_DIR/latency" > /dev/null 2>&1; log "rc=$?"
log "tamper suite";         uv run --no-sync pytest -v tests/test_tamper_suite.py tests/test_audit.py > "$EVIDENCE_DIR/tamper-suite.txt" 2>&1; log "rc=$?"
log "adaptive attack";      mkdir -p "$EVIDENCE_DIR/adaptive"; uv run --no-sync python redteam/adaptive.py --out "$EVIDENCE_DIR/adaptive" > "$EVIDENCE_DIR/adaptive/summary.txt" 2>&1
if [ "${ABLATION:-0}" = "1" ]; then
  log "ablation";            EVIDENCE_ROOT="$EVIDENCE_DIR" LIVE="${LIVE:-1}" scripts/ablation.sh > "$EVIDENCE_DIR/ablation.txt" 2>&1
fi
uv run --no-sync python scripts/summarize.py --latest "$EVIDENCE_DIR" | tee "$EVIDENCE_DIR/summary.txt"
uv run --no-sync python scripts/stats.py "$EVIDENCE_DIR" | tee "$EVIDENCE_DIR/stats.txt"
for d in "$EVIDENCE_DIR"/*/; do f=$(ls -d "$d"*/ 2>/dev/null | tail -1); [ -f "$f/audit-test.txt" ] && echo "$(basename "$d"): $(grep -o 'AUDIT: [A-Z]*' "$f/audit-test.txt")"; done | tee "$EVIDENCE_DIR/audit-summary.txt"
log "done"
