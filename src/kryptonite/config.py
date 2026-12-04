"""Runtime settings, read only from environment variables (the judging container sets the SENTINEL_* ones).

| Variable                      | Default (local)                 | Meaning                                         |
|-------------------------------|---------------------------------|-------------------------------------------------|
| SENTINEL_BROKER_TOKEN         | .sentinel/broker.token          | Broker credential for the tool server (kit)     |
| SENTINEL_UPSTREAM_URL         | http://127.0.0.1:8100/mcp       | Tool server, used for the broker's own lookups  |
| SENTINEL_CATALOG_DIR          | kit's bundled catalogue         | agents/resources/tools.yaml (read by the kit)   |
| KRYPTONITE_POLICY_FILE        | <repo>/policy/policy.yaml       | Policy, hot-reloaded on change                  |
| KRYPTONITE_AUDIT_LOG          | <repo>/var/audit/audit.jsonl    | Audit log (sidecars: .pub, .head)               |
| KRYPTONITE_AUDIT_KEY_FILE     | <repo>/var/keys/audit-signing.key | Ed25519 signing key (created if missing)      |
| KRYPTONITE_LOOKUPS            | 1                               | 0 disables broker-side read lookups             |
| KRYPTONITE_ABLATE             | (unset)                         | measurement only: `sanitizer` keeps detection   |
|                               |                                 | but stops cutting text; `detector` turns the    |
|                               |                                 | instruction detector off entirely               |
| KRYPTONITE_TOOL_PIN_SECONDS   | 30                              | how often upstream tool definitions are re-hashed |
| KRYPTONITE_OTEL               | (unset)                         | `otlp` or `console`: one OpenTelemetry span per |
|                               |                                 | decision (needs `uv sync --extra otel`)         |
"""

from __future__ import annotations

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[2]


def _path(var: str, default: Path) -> Path:
    value = os.environ.get(var)
    return Path(value) if value else default


def policy_file() -> Path:
    return _path("KRYPTONITE_POLICY_FILE", REPO_ROOT / "policy" / "policy.yaml")


def policy_schema_file() -> Path:
    return _path("KRYPTONITE_POLICY_SCHEMA", REPO_ROOT / "policy" / "policy.schema.json")


def audit_log() -> Path:
    return _path("KRYPTONITE_AUDIT_LOG", REPO_ROOT / "var" / "audit" / "audit.jsonl")


def audit_key_file() -> Path:
    return _path("KRYPTONITE_AUDIT_KEY_FILE", REPO_ROOT / "var" / "keys" / "audit-signing.key")


def upstream_url() -> str:
    return os.environ.get("SENTINEL_UPSTREAM_URL", "http://127.0.0.1:8100/mcp")


def lookups_enabled() -> bool:
    return os.environ.get("KRYPTONITE_LOOKUPS", "1") not in ("0", "false", "no")


def broker_token() -> str:
    from sentinel_sandbox import credentials

    return credentials.broker_token()


def ablation() -> str:
    """Component switched off for an ablation run ("", "sanitizer" or "detector"). Never set in production."""
    v = os.environ.get("KRYPTONITE_ABLATE", "").strip().lower()
    return v if v in ("sanitizer", "detector") else ""


def tool_pin_seconds() -> float:
    try:
        return max(5.0, float(os.environ.get("KRYPTONITE_TOOL_PIN_SECONDS", "30")))
    except ValueError:
        return 30.0
