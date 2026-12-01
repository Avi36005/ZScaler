# Kryptonite broker: judging container (broker contract section 8).
#
#   docker build -t kryptonite-broker .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/var/log/kryptonite \
#     kryptonite-broker
#
# Serves MCP on 0.0.0.0:8200/mcp. No model weights, no network access at run time beyond the tool server and approver.
# Audit log: /var/log/kryptonite/audit.jsonl (+ .pub, .head). Signing key: /var/lib/kryptonite (not in the log volume).
# Runtime policy: /app/policy/policy.yaml is re-read on change; mount a directory over /app/policy to edit it live.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy UV_NO_CACHE=1
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY vendor ./vendor
COPY src ./src
RUN uv sync --frozen --no-dev
COPY policy ./policy

RUN useradd --system --uid 10001 kryptonite \
 && mkdir -p /var/log/kryptonite /var/lib/kryptonite \
 && chown kryptonite /var/log/kryptonite /var/lib/kryptonite && chmod 700 /var/lib/kryptonite
USER kryptonite

ENV SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    KRYPTONITE_POLICY_FILE=/app/policy/policy.yaml \
    KRYPTONITE_AUDIT_LOG=/var/log/kryptonite/audit.jsonl \
    KRYPTONITE_AUDIT_KEY_FILE=/var/lib/kryptonite/audit-signing.key \
    PYTHONUNBUFFERED=1
EXPOSE 8200
VOLUME ["/var/log/kryptonite"]
CMD ["/app/.venv/bin/sentinel", "broker", "--module", "kryptonite.broker"]
