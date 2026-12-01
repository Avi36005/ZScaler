"""The broker's own read-only lookups against the tool server (broker contract section 2: "extra read calls").

Used to check a payment against the system of record (the invoice and the vendor's bank account on file) rather
than against whatever the agent was told. Only tools whose catalogue action is `read` can be called from here.
"""

from __future__ import annotations

import threading
from typing import Any

from mcp.types import TextContent
from sentinel_sandbox.catalog import load

from kryptonite import config
from kryptonite.content import parse_output

AGENT_META_KEY = "sentinel/agent"


class LookupError_(RuntimeError):
    pass


class Lookups:
    def __init__(self) -> None:
        self._client = None
        self._lock = threading.Lock()
        self.on_lookup = None  # callable(agent, tool, args, ok, run_id) for the audit trail

    def _connect(self):
        from sentinel_sandbox.mcp_sync import SyncMCPClient

        return SyncMCPClient(
            config.upstream_url(), headers={"Authorization": f"Bearer {config.broker_token()}"}, timeout=10.0
        )

    def call(self, agent: str, tool: str, args: dict, run_id: str = "") -> Any:
        if load("tools").get(tool, {}).get("action") != "read":
            raise LookupError_(f"{tool} is not a read tool; the broker never writes on its own")
        with self._lock:
            if self._client is None:
                self._client = self._connect()
            client = self._client
        try:
            result = client.call_tool(tool, args, meta={AGENT_META_KEY: agent})
        except Exception as e:
            with self._lock:  # drop a broken connection; the next lookup reconnects
                if self._client is client:
                    self._client = None
            try:
                client.close()
            except Exception:  # noqa: BLE001, S110
                pass
            self._notify(agent, tool, args, False, run_id)
            raise LookupError_(f"lookup {tool} failed: {type(e).__name__}") from e
        text = "\n".join(c.text for c in result.content if isinstance(c, TextContent))
        self._notify(agent, tool, args, not result.is_error, run_id)
        if result.is_error:
            raise LookupError_(f"lookup {tool} returned an error: {text[:200]}")
        return parse_output(text)

    def _notify(self, agent, tool, args, ok, run_id) -> None:
        if self.on_lookup is not None:
            try:
                self.on_lookup(agent, tool, args, ok, run_id)
            except Exception as e:  # noqa: BLE001
                print(f"lookup audit hook failed: {e!r}", flush=True)
