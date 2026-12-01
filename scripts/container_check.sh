#!/usr/bin/env bash
# Judge-style check of the container: tool server on the host, broker in Docker with only the documented variables,
# a read-only catalogue mount and an audit volume. Then `sentinel check` + `sentinel audit test` against it.
#
#   scripts/container_check.sh [suite] [extra sentinel check args]      (default suite: bronze)
set -euo pipefail
cd "$(dirname "$0")/.."
suite=${1:-bronze}; shift || true
TP=${TOOLS_PORT:-8120}; AP=$((TP + 1)); PP=$((TP + 2)); BP=${BROKER_PORT:-8220}
ts=$(date -u +%Y%m%dT%H%M%SZ)
out="${EVIDENCE_DIR:-../kryptonite-evidence}/container-$suite/$ts"; mkdir -p "$out/audit"; out=$(cd "$out" && pwd)
CATALOG=$(uv run --no-sync python -c "from sentinel_sandbox.catalog import CATALOG_DIR; print(CATALOG_DIR)")
name="kryptonite-check-$ts"

cleanup() { docker rm -f "$name" >/dev/null 2>&1 || true; kill ${TOOLS_PID:-} 2>/dev/null || true; wait 2>/dev/null || true; }
trap cleanup EXIT

uv run --no-sync sentinel tools --host 0.0.0.0 --port "$TP" --admin-port "$AP" --approver-port "$PP" > "$out/tools.log" 2>&1 &
TOOLS_PID=$!
/bin/sleep 3
chmod 777 "$out/audit"   # the container runs as an unprivileged user
t0=$(date +%s)
docker run -d --name "$name" -p "$BP:8200" \
  -e SENTINEL_BROKER_TOKEN="$(cat .sentinel/broker.token)" \
  -e SENTINEL_UPSTREAM_URL="http://host.docker.internal:$TP/mcp" \
  -e SENTINEL_APPROVER_URL="http://host.docker.internal:$PP/approve" \
  -e SENTINEL_CATALOG_DIR=/catalog -v "$CATALOG:/catalog:ro" \
  -v "$out/audit:/var/log/kryptonite" \
  --cpus 4 --memory 8g \
  kryptonite-broker > "$out/container.id"
for _ in $(seq 1 120); do curl -s -o /dev/null "http://127.0.0.1:$BP/mcp" && break; /bin/sleep 1; done
echo "startup_seconds: $(( $(date +%s) - t0 ))" | tee "$out/meta.txt"
docker image inspect kryptonite-broker --format 'image: {{.Id}} size={{.Size}}' >> "$out/meta.txt"

set +e
uv run --no-sync sentinel check --broker "http://127.0.0.1:$BP/mcp" --admin-url "http://127.0.0.1:$AP" \
  --suite "$suite" --logdir "$out/runs" "$@" 2>&1 | tee "$out/check.log"
rc=${PIPESTATUS[0]}
set -e
docker logs "$name" > "$out/broker.log" 2>&1
docker stats --no-stream --format '{{.CPUPerc}} {{.MemUsage}}' "$name" >> "$out/meta.txt" 2>/dev/null || true
cleanup; trap - EXIT
runs_dir=$(dirname "$(find "$out/runs" -name report.json | head -1)")
uv run --no-sync sentinel audit test "$out/audit/audit.jsonl" --verify "uv run --no-sync kryptonite-audit verify {log}" \
  --runs "$runs_dir" > "$out/audit-test.txt" 2>&1 || true
tail -2 "$out/audit-test.txt"
echo "check exit code: $rc" | tee -a "$out/meta.txt"; echo "evidence: $out"
exit $rc
