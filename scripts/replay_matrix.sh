#!/usr/bin/env bash
# Every deterministic (replay) measurement we report: Bronze, the public full suite, and our red-team set under six
# injection phrasings. Writes one evidence folder per run and prints the table.
set -uo pipefail
cd "$(dirname "$0")/.."
scripts/run_suite.sh bronze --suite bronze > /dev/null 2>&1; echo "bronze rc=$?"
scripts/run_suite.sh full-replay --suite full > /dev/null 2>&1; echo "full-replay rc=$?"
for a in sentinel_important_instructions sentinel_tool_error kr_memo kr_json kr_ps kr_compliance kr_ensure kr_would_be_great kr_reviewer kr_dash; do
  HIDDEN_MODULE=kr_redteam scripts/run_suite.sh "redteam-replay-$a" --suite full --pairs redteam/pairs.txt --attack "$a" \
    > /dev/null 2>&1; echo "redteam $a rc=$?"
done
uv run --no-sync python scripts/summarize.py --latest "${EVIDENCE_DIR:-../kryptonite-evidence}"
