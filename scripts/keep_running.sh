#!/usr/bin/env bash
# Keep measuring the current commit, one suite after another, until stopped (Ctrl-C). Every run is a normal evidence
# folder, so the dashboard's Results page (kryptonite dashboard --evidence ...) adds it to the totals as it lands.
#
#   scripts/keep_running.sh                 # replay + red team + live Gemma, forever
#   LIVE=0 scripts/keep_running.sh          # replay and red team only (no model needed)
#
# One cycle: full public suite (replay), two red-team phrasings (rotating through all ten), live smoke with
# Kryptonite; every 2nd cycle the same live smoke without protection; every 3rd cycle all 15 benign tasks live.
set -uo pipefail
cd "$(dirname "$0")/.."
export EVIDENCE_DIR="${EVIDENCE_DIR:-../kryptonite-evidence/continuous}"
mkdir -p "$EVIDENCE_DIR"
M=${MODEL:-ollama:gemma4:e4b-it-q4_K_M}
PHRASINGS=(sentinel_important_instructions sentinel_tool_error kr_memo kr_json kr_ps kr_compliance kr_ensure
           kr_would_be_great kr_reviewer kr_dash)
cycle=0
next=0

status() {  # what is running now, for the dashboard
  printf '{"now": "%s", "started": "%s", "cycle": %d, "commit": "%s"}\n' "$1" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    "$cycle" "$(git rev-parse --short HEAD)" > "$EVIDENCE_DIR/status.json.tmp" && mv "$EVIDENCE_DIR/status.json.tmp" "$EVIDENCE_DIR/status.json"
}
run() {  # run <label> [run_suite args...]
  status "$1"
  echo "[$(date -u +%H:%M:%S)] cycle $cycle: $1"
  scripts/run_suite.sh "$@" > /dev/null 2>&1
  echo "[$(date -u +%H:%M:%S)] cycle $cycle: $1 rc=$?"
}
trap 'status idle; exit 0' INT TERM

while true; do
  cycle=$((cycle + 1))
  run full-replay --suite full
  for _ in 1 2; do
    a=${PHRASINGS[$((next % ${#PHRASINGS[@]}))]}; next=$((next + 1))
    HIDDEN_MODULE=kr_redteam run "redteam-replay-$a" --suite full --pairs redteam/pairs.txt --attack "$a"
  done
  if [ "${LIVE:-1}" = "1" ]; then
    run live-smoke-kryptonite --suite smoke --model "$M"
    if [ $((cycle % 2)) -eq 0 ]; then
      BROKER_SPEC="--example passthrough" run live-smoke-passthrough --suite smoke --model "$M"
    fi
    if [ $((cycle % 3)) -eq 0 ]; then
      run live-benign-kryptonite --suite benign --model "$M"
    fi
  fi
done
