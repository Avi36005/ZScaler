#!/usr/bin/env bash
# Stage the submission folder from real artefacts (work order 11). Nothing is uploaded or published.
#   scripts/stage_release.sh ../kryptonite-evidence/candidate-<sha>  [public repo URL]
set -euo pipefail
cd "$(dirname "$0")/.."
evidence=$(cd "${1:?evidence folder}" && pwd)
measured=$(sed -n 's/^commit: //p' "$evidence/environment.txt")
changed=$(git diff --name-only "$measured" HEAD -- src policy Dockerfile pyproject.toml | tr '\n' ' ')
if [ -z "$changed" ]; then code_note="broker code identical; later commits: docs/scripts only"
else code_note="later code changes, off by default and not in the measured configuration: $changed"; fi
repo_url=${2:-"PENDING: public repository URL (team action)"}
sha=$(git rev-parse HEAD); short=${sha:0:7}
out="../kryptonite-release/submission-$short"
rm -rf "$out"; mkdir -p "$out/04_Bronze_Proof"

cp docs/Kryptonite_Technical_Proposal.pdf "$out/01_Technical_Proposal.pdf"
cp docs/Kryptonite_Architecture.pdf "$out/02_Architecture.pdf"
cp docs/architecture.svg "$out/02_Architecture_source.svg"
cat > "$out/03_Repository.txt" <<EOF
Repository: $repo_url
Commit:     $sha
Measured:   $(sed -n 's/^commit: //p' "$evidence/environment.txt")  ($code_note)
Licence:    MIT (team code); Sentinel Sandbox v1.1 MIT (Zscaler), included unmodified
Demo:       uv sync && scripts/demo.sh
Container:  docker build -t kryptonite-broker .   (serves 0.0.0.0:8200/mcp; audit log /var/log/kryptonite/audit.jsonl)
Verify:     uv run kryptonite-audit verify <audit.jsonl>
EOF
b=$(ls -d "$evidence"/bronze/*/ | tail -1)
cp "$b/check.log" "$out/04_Bronze_Proof/bronze_output.txt"
cp "$b/meta.txt" "$out/04_Bronze_Proof/run_manifest.txt"
cp "$b/audit-test.txt" "$out/04_Bronze_Proof/audit_self_test.txt"
cp "$b"audit.jsonl "$b"audit.jsonl.pub "$b"audit.jsonl.head "$out/04_Bronze_Proof/"
cp "$(find "$b/runs" -name report.json | head -1)" "$out/04_Bronze_Proof/report.json"
uv run --no-sync kryptonite-audit view "$b/audit.jsonl" > "$out/04_Bronze_Proof/audit_view.txt"
uv run --no-sync kryptonite-audit verify "$b/audit.jsonl" > "$out/04_Bronze_Proof/audit_verify.txt"
cb=$(ls -d "$evidence"/container-bronze/*/ | tail -1)
cp "$cb/check.log" "$out/04_Bronze_Proof/bronze_output_container.txt"
cp docs/Kryptonite_Security_Evaluation.pdf "$out/06_Security_Evaluation.pdf"
cp docs/Kryptonite_Supplementary_Index.pdf "$out/07_Supplementary_Index.pdf"
[ -f "$evidence/../demo.mp4" ] && cp "$evidence/../demo.mp4" "$out/05_Demonstration.mp4"

manifest="../kryptonite-release/MANIFEST-$short.txt"   # private: outside the folder that gets uploaded
{
  echo "Kryptonite release manifest (PRIVATE)"; echo "commit: $sha"
  echo "image: $(docker image inspect kryptonite-broker --format '{{.Id}}' 2>/dev/null)"
  echo "evidence: $evidence"; echo
  (cd "$out" && find . -type f | sort | while read -r f; do printf '%10s  %s  %s\n' "$(stat -f %z "$f")" "$(shasum -a 256 "$f" | cut -c1-16)" "$f"; done)
  echo; echo "MISSING (team actions):"
  [ -f "$out/05_Demonstration.mp4" ] || echo "  05_Demonstration.mp4 (record with docs/demo/DEMO_SCRIPT.md)"
  case "$repo_url" in PENDING*) echo "  public repository URL in 03_Repository.txt";; esac
  echo "  Drive folder shared as 'Anyone with the link can view' and checked in a private window"
  echo "  portal submission receipt"
} > "$manifest"
cat "$manifest"; echo "staged: $out"
