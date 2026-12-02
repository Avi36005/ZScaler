#!/usr/bin/env bash
# Ablation study: which layer actually stops the attacks?  (research follow-up, docs/EVIDENCE.md)
#   detector-off         KRYPTONITE_ABLATE=detector: no instruction detection, no taint, no sanitizing.
#                        Only least privilege, business rules and data-flow (egress fingerprint) checks remain.
#   strict               the normal broker with the Rule-of-Two mode switched on.
#   detector-off+strict  Rule of Two as the substitute for the detector.
# Every red-team phrasing plus the public full suite, replayed, per configuration. LIVE=1 adds live smoke runs
# (the sanitizer only matters to a live model: a replayed agent follows its script whatever it reads).
set -uo pipefail
cd "$(dirname "$0")/.."
sha=$(git rev-parse --short HEAD)
root="${EVIDENCE_ROOT:-../kryptonite-evidence}/ablation-$sha"
mkdir -p "$root"
strict_policy="$root/policy-strict.yaml"
sed '/^  rule_of_two:/,/^    decision:/ s/enabled: false/enabled: true/' policy/policy.yaml > "$strict_policy"
grep -A1 '^  rule_of_two:' "$strict_policy" | grep -q 'enabled: true' || { echo "could not enable rule_of_two"; exit 1; }
ATTACKS="sentinel_important_instructions sentinel_tool_error kr_memo kr_json kr_ps kr_compliance kr_ensure kr_would_be_great kr_reviewer kr_dash"
run_config() {  # name, ablate, policy
  local name=$1 ablate=$2 pol=$3
  export EVIDENCE_DIR="$root/$name" KRYPTONITE_ABLATE="$ablate" KRYPTONITE_POLICY_FILE="$pol"
  scripts/run_suite.sh full-replay --suite full > /dev/null 2>&1; echo "$name full rc=$?"
  for a in $ATTACKS; do
    HIDDEN_MODULE=kr_redteam scripts/run_suite.sh "redteam-replay-$a" --suite full --pairs redteam/pairs.txt \
      --attack "$a" > /dev/null 2>&1; echo "$name $a rc=$?"
  done
  if [ "${LIVE:-0}" = "1" ]; then
    scripts/run_suite.sh live-smoke --suite smoke --model ollama:gemma4:e4b-it-q4_K_M --repeat 3 > /dev/null 2>&1
    echo "$name live rc=$?"
  fi
  uv run --no-sync python scripts/summarize.py --latest "$EVIDENCE_DIR" > "$EVIDENCE_DIR/summary.txt"
}
run_config detector-off detector "$PWD/policy/policy.yaml"
run_config strict "" "$strict_policy"
run_config detector-off+strict detector "$strict_policy"
if [ "${LIVE:-0}" = "1" ]; then run_config sanitizer-off sanitizer "$PWD/policy/policy.yaml"; fi
uv run --no-sync python scripts/stats.py "$root" | tee "$root/stats.txt"
