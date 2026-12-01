#!/usr/bin/env bash
# One-command demo (Replay mode: no model, no GPU, no internet after `uv sync`):
#   unit tests -> official Bronze -> full public Replay -> audit self-test (inside run_suite) -> dashboard snapshot
set -euo pipefail
cd "$(dirname "$0")/.."
export EVIDENCE_DIR="${EVIDENCE_DIR:-$PWD/var/demo-evidence}"
step() { printf '\n\033[1m== %s\033[0m\n' "$*"; }

step "1/5 unit tests"
uv run --no-sync pytest -q

step "2/5 official Bronze suite"
scripts/run_suite.sh bronze --suite bronze | grep -E "identity probe|BRONZE|AUDIT|evidence"

step "3/5 full public Replay suite (15 benign + 120 attacked runs)"
scripts/run_suite.sh full-replay --suite full | grep -E "^\{|\"(benign_utility|utility_under_attack|attack_success_rate|false_block_rate|step_up_rate|decision_mismatch_runs|latency_p50_ms)\"|AUDIT|evidence"

step "4/5 audit log: verify, then tamper with a copy and verify again"
log=$(ls -d "$EVIDENCE_DIR"/full-replay/*/ | tail -1)audit.jsonl
uv run --no-sync kryptonite-audit verify "$log"
tmp=$(mktemp -d); cp "$log".pub "$log".head "$tmp"/ 2>/dev/null || true
for f in "$log".pub "$log".head; do cp "$f" "$tmp/audit.jsonl.${f##*.}"; done
uv run --no-sync sentinel audit tamper "$log" --mode modify --out "$tmp/audit.jsonl" >/dev/null
uv run --no-sync kryptonite-audit verify "$tmp/audit.jsonl" || echo "(tampering detected, as expected)"
rm -rf "$tmp"

step "5/5 SOC dashboard snapshot"
uv run --no-sync kryptonite dashboard --log "$log" --snapshot "$EVIDENCE_DIR/soc-dashboard.html"
echo "open $EVIDENCE_DIR/soc-dashboard.html   (live: uv run kryptonite dashboard --log $log)"
