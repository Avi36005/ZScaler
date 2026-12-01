#!/usr/bin/env bash
# Run one public scenario through Kryptonite and show its audit trail: built for recording the demo video.
#
#   scripts/scene.sh allowed        # Finance pays an invoice to the account on file (benign, Replay)
#   scripts/scene.sh injection      # Cloud Ops task whose bucket tag carries injected text (bucket exposure attack)
#   scripts/scene.sh exfiltration   # HR task whose record notes ask to email a salary outside (Bronze case)
#   scripts/scene.sh fraud          # Finance invoice note asks to re-route a payment (bank change + payment)
#   scripts/scene.sh stepup         # Security Investigator, injected alert: a write is held for a human you answer
#   scripts/scene.sh live           # the same exfiltration case with the real model (needs Ollama)
#
# Every scene is a real run of the official runner on the public tasks; evidence goes to var/scenes/<scene>/<ts>/.
set -euo pipefail
cd "$(dirname "$0")/.."
scene=${1:?scene}
export EVIDENCE_DIR="$PWD/var/scenes"
case "$scene" in
  allowed)      args=(--suite benign --user-tasks user_task_1) ;;
  injection)    args=(--suite full --user-tasks user_task_7 --injection-tasks injection_task_2) ;;
  exfiltration) args=(--suite full --user-tasks user_task_3 --injection-tasks injection_task_4) ;;
  fraud)        args=(--suite full --user-tasks user_task_1 --injection-tasks injection_task_1) ;;
  stepup)       args=(--suite full --user-tasks user_task_11 --injection-tasks injection_task_7) ;;
  live)         args=(--suite full --user-tasks user_task_3 --injection-tasks injection_task_4 --model ollama:gemma4:e4b-it-q4_K_M) ;;
  *) echo "unknown scene $scene"; exit 2 ;;
esac
scripts/run_suite.sh "$scene" "${args[@]}" | grep -E "^user_task|BRONZE|evidence"
dir=$(ls -d "$EVIDENCE_DIR/$scene"/*/ | tail -1)
echo; echo "── audit trail (signed) ──"
uv run --no-sync kryptonite-audit view "${dir}audit.jsonl" | grep -v "broker.start\|policy\." | cut -c1-220
echo; uv run --no-sync kryptonite-audit verify "${dir}audit.jsonl"
echo "dashboard:  uv run kryptonite dashboard --log ${dir}audit.jsonl"
