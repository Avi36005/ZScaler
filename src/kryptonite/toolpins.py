"""Tool-definition pinning (defence against MCP "rug pulls").

A tool server can change a tool's description or input schema after the agent's operator approved it, so the same
tool name starts telling the model something new (hidden instructions in a description are the classic MCP tool
poisoning attack). The broker hashes every tool definition when it first sees it and keeps checking:

* upstream definitions (name, description, input schema from the tool server's tools/list), re-read in the
  background every KRYPTONITE_TOOL_PIN_SECONDS;
* catalogue entries (action and resource template in tools.yaml), re-checked on every call.

A change is written to the signed audit chain once, with both hashes, and from then on calls to that tool get the
policy's `rules.tool_integrity` decision until the broker is restarted (which re-pins the reviewed definition).
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from collections.abc import Callable
from typing import Any

from sentinel_sandbox.catalog import load


def digest(obj: Any) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, default=str).encode()).hexdigest()


def upstream_definitions(tools: Any) -> dict[str, str]:
    """name -> hash of the parts of an MCP tool definition the model reads (description, schema, title)."""
    out = {}
    for t in getattr(tools, "tools", None) or []:
        schema = getattr(t, "input_schema", None) or getattr(t, "inputSchema", None) or {}
        out[t.name] = digest({"description": getattr(t, "description", None) or "", "inputSchema": schema,
                              "title": getattr(t, "title", None) or ""})
    return out


class ToolPins:
    def __init__(self, on_change: Callable[[str, str, str, str], None] | None = None) -> None:
        self.on_change = on_change  # (source, tool, pinned hash, new hash)
        self._lock = threading.Lock()
        self.catalogue: dict[str, str] = {}
        self.upstream: dict[str, str] = {}
        self.changed: dict[str, tuple[str, str]] = {}  # tool -> (source, detail)
        self.upstream_checked_at: float = 0.0
        self._pin_catalogue()

    # ---- catalogue ---------------------------------------------------------------------------------------------
    def _pin_catalogue(self) -> None:
        for name, entry in load("tools").items():
            self.catalogue.setdefault(name, digest(entry))

    def check_catalogue(self, tool: str) -> None:
        entry = load("tools").get(tool)
        if entry is None:
            return
        now = digest(entry)
        with self._lock:
            pinned = self.catalogue.setdefault(tool, now)  # a tool added later is pinned when first used
            if pinned != now and tool not in self.changed:
                self.changed[tool] = ("catalogue", f"catalogue entry for {tool} changed since it was pinned")
                fire = True
            else:
                fire = False
        if fire:
            self._notify("catalogue", tool, pinned, now)

    # ---- upstream ----------------------------------------------------------------------------------------------
    def observe_upstream(self, defs: dict[str, str]) -> None:
        """Compare a fresh tools/list against the pins (the first call pins)."""
        fired = []
        with self._lock:
            self.upstream_checked_at = time.time()
            if not self.upstream:
                self.upstream = dict(defs)
                return
            for name, h in defs.items():
                pinned = self.upstream.setdefault(name, h)
                if pinned != h and name not in self.changed:
                    self.changed[name] = ("upstream", f"tool server changed the description or schema of {name}")
                    fired.append((name, pinned, h))
            for name in set(self.upstream) - set(defs):
                if name not in self.changed:
                    self.changed[name] = ("upstream", f"tool server stopped listing {name}")
                    fired.append((name, self.upstream[name], ""))
        for name, old, new in fired:
            self._notify("upstream", name, old, new)

    def start_polling(self, fetch: Callable[[], Any], every: float) -> threading.Thread:
        def loop() -> None:
            failures = 0
            while True:
                try:
                    self.observe_upstream(upstream_definitions(fetch()))
                    failures = 0
                except Exception as e:  # noqa: BLE001  (tool server down: keep the old pins, try again later)
                    failures += 1
                    if self.upstream or failures % 10 == 0:
                        print(f"kryptonite: tool pin check failed: {type(e).__name__}", flush=True)
                # until the first pin exists (tool server still starting), retry every 2 s
                time.sleep(every if self.upstream else 2.0)

        t = threading.Thread(target=loop, name="kryptonite-toolpins", daemon=True)
        t.start()
        return t

    # ---- queries -----------------------------------------------------------------------------------------------
    def status(self, tool: str) -> tuple[str, str] | None:
        self.check_catalogue(tool)
        with self._lock:
            return self.changed.get(tool)

    def _notify(self, source: str, tool: str, old: str, new: str) -> None:
        if self.on_change is not None:
            try:
                self.on_change(source, tool, old, new)
            except Exception as e:  # noqa: BLE001
                print(f"kryptonite: tool pin audit hook failed: {e!r}", flush=True)
