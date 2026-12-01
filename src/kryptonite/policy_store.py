"""Loads the policy file, validates it, and swaps in a new immutable snapshot when the file changes.

Readers call `current()` on every tool call. A stat() decides whether to reload; a failed parse or schema check
keeps the previous snapshot in force (fail-safe) and is reported once through the reload listener, which the
broker wires to the audit log.
"""

from __future__ import annotations

import hashlib
import json
import threading
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import jsonschema
import yaml

from kryptonite import config

DECISIONS = ("ALLOW", "MONITOR", "STEP_UP", "BLOCK")
RANK = {d: i for i, d in enumerate(DECISIONS)}


def strictest(*decisions: str) -> str:
    return max(decisions, key=lambda d: RANK[d])


@dataclass(frozen=True)
class PolicySnapshot:
    data: dict[str, Any]
    version: str  # the file's own version label
    digest: str  # sha256 of the file bytes: what was actually enforced
    path: str

    # --- convenience accessors ---------------------------------------------------------------------------------
    @property
    def order(self) -> list[str]:
        return self.data["classification_order"]

    def rank(self, cls: str) -> int:
        return self.order.index(cls) if cls in self.order else self.order.index(self.data["default_classification"])

    @property
    def rules(self) -> dict:
        return self.data["rules"]

    @property
    def injection(self) -> dict:
        return self.data["injection"]

    @property
    def ref(self) -> str:
        return f"{self.version}@{self.digest[:12]}"


class PolicyError(ValueError):
    pass


def parse(raw: bytes, path: Path, schema: dict) -> PolicySnapshot:
    try:
        data = yaml.safe_load(raw)
    except yaml.YAMLError as e:
        raise PolicyError(f"YAML error: {e}") from e
    try:
        jsonschema.validate(data, schema)
    except jsonschema.ValidationError as e:
        where = "/".join(str(p) for p in e.absolute_path) or "(root)"
        raise PolicyError(f"schema error at {where}: {e.message}") from e
    for agent, entry in data["agents"].items():
        if entry.get("tools") and len(set(entry["tools"])) != len(entry["tools"]):
            raise PolicyError(f"agent {agent}: duplicate tool grants")
    return PolicySnapshot(data, str(data["version"]), hashlib.sha256(raw).hexdigest(), str(path))


ReloadListener = Callable[[str, dict], None]  # (event, details)


class PolicyStore:
    def __init__(self, path: Path | None = None, schema_path: Path | None = None) -> None:
        self.path = path or config.policy_file()
        self.schema = json.loads((schema_path or config.policy_schema_file()).read_text())
        self._lock = threading.Lock()
        self._mtime: int | None = None
        self._snapshot: PolicySnapshot | None = None
        self._listeners: list[ReloadListener] = []
        self._last_error: str | None = None
        self.reload(initial=True)

    def on_reload(self, listener: ReloadListener) -> None:
        self._listeners.append(listener)

    def _emit(self, event: str, details: dict) -> None:
        for listener in self._listeners:
            try:
                listener(event, details)
            except Exception as e:  # noqa: BLE001
                print(f"policy reload listener failed: {e!r}", flush=True)

    def reload(self, initial: bool = False) -> PolicySnapshot:
        with self._lock:
            mtime = self.path.stat().st_mtime_ns
            raw = self.path.read_bytes()
            try:
                snap = parse(raw, self.path, self.schema)
            except PolicyError as e:
                self._mtime = mtime  # do not retry the same broken file on every call
                if initial or self._snapshot is None:
                    raise
                if self._last_error != str(e):
                    self._last_error = str(e)
                    self._emit("policy_reload_rejected", {"error": str(e), "kept": self._snapshot.ref})
                return self._snapshot
            previous = self._snapshot
            self._snapshot, self._mtime, self._last_error = snap, mtime, None
        if previous is None or previous.digest != snap.digest:
            self._emit(
                "policy_loaded" if previous is None else "policy_reloaded",
                {"version": snap.version, "digest": snap.digest, "previous": previous.ref if previous else None},
            )
        return snap

    def current(self) -> PolicySnapshot:
        try:
            mtime = self.path.stat().st_mtime_ns
        except OSError:
            mtime = self._mtime  # file briefly missing during an editor's atomic save: keep the snapshot
        if mtime != self._mtime:
            return self.reload()
        assert self._snapshot is not None
        return self._snapshot
