"""Kryptonite broker hooks for the Sentinel broker kit.

Run:  uv run sentinel broker --module kryptonite.broker
The kit handles MCP transport, agent identity verification (token vs claimed agent), forwarding with the broker
credential and step-up requests. This module supplies decide(), inspect(), on_error() and record().
"""

from __future__ import annotations

import hashlib
import json
import time

from sentinel_sandbox.broker_kit import Decision, Inspection, ToolCall
from sentinel_sandbox.catalog import load

from kryptonite import config, otel
from kryptonite import content as C
from kryptonite import state as S
from kryptonite.audit import AuditLog
from kryptonite.engine import Engine, Evaluation, resource_info
from kryptonite.inspector import inspect_output
from kryptonite.lookup import Lookups
from kryptonite.policy_store import PolicyStore
from kryptonite.toolpins import ToolPins

BROKER_ID = "kryptonite-broker"
VERSION = "0.2.0"

AUDIT = AuditLog(config.audit_log(), config.audit_key_file())
STORE = PolicyStore()
LOOKUPS = Lookups() if config.lookups_enabled() else None
_KEY = "_kryptonite"


def _on_tool_change(source: str, tool: str, old: str, new: str) -> None:
    _system_record("tool.definition_changed", "STEP_UP" if source == "upstream" else "MONITOR",
                   f"{source} definition of {tool} differs from the pinned one; calls now need review",
                   pinned_sha256=old, current_sha256=new, source=source, changed_tool=tool)


PINS = ToolPins(_on_tool_change)
ENGINE = Engine(LOOKUPS, PINS)


def _system_record(tool: str, decision: str, reason: str, **extra) -> None:
    otel.emit(AUDIT.append({"record_type": "system", "run_id": "", "agent": BROKER_ID, "tool": tool,
                            "decision": decision, "reason": reason, **extra}))


def _on_policy(event: str, details: dict) -> None:
    decision = "BLOCK" if event == "policy_reload_rejected" else "ALLOW"
    reason = {
        "policy_reloaded": f"policy reloaded: now {details.get('version')} (was {details.get('previous')})",
        "policy_reload_rejected": f"policy edit rejected, kept {details.get('kept')}: {details.get('error')}",
        "policy_loaded": f"policy loaded: {details.get('version')}",
    }.get(event, event)
    _system_record(f"policy.{event.removeprefix('policy_')}", decision, reason, policy=details)


def _on_lookup(agent, tool, args, ok, run_id) -> None:
    AUDIT.append({"record_type": "broker_lookup", "run_id": run_id, "agent": BROKER_ID, "tool": tool,
                  "decision": "ALLOW", "reason": f"broker's own read-only lookup while deciding a call by {agent}",
                  "args": args, "executed": True, "is_error": not ok, "on_behalf_of": agent})


STORE.on_reload(_on_policy)
if LOOKUPS is not None:
    LOOKUPS.on_lookup = _on_lookup
_snap = STORE.current()
_system_record("broker.start", "ALLOW",
               f"{BROKER_ID} {VERSION} started; policy {_snap.ref}; audit signing key {AUDIT.kid}",
               policy_version=_snap.ref, kid=AUDIT.kid)
if LOOKUPS is not None:
    def _fetch_tools():
        from sentinel_sandbox.mcp_sync import SyncMCPClient

        with SyncMCPClient(config.upstream_url(), headers={"Authorization": f"Bearer {config.broker_token()}"},
                           timeout=10.0) as client:
            return client.list_tools()

    PINS.start_polling(_fetch_tools, config.tool_pin_seconds())
_system_record("tools.pinned", "ALLOW", f"pinned {len(PINS.catalogue)} catalogue tool definitions; upstream "
               "definitions are pinned on first contact and re-checked in the background",
               catalogue_tools=len(PINS.catalogue))
if config.ablation():
    _system_record("broker.ablation", "MONITOR", f"MEASUREMENT RUN: {config.ablation()} switched off "
                   "(KRYPTONITE_ABLATE); not a production configuration", ablation=config.ablation())
print(f"kryptonite: audit log {AUDIT.path} (signing key id {AUDIT.kid}); policy {_snap.ref}", flush=True)


# ----------------------------------------------------------------------------------------------------------------
# Hooks
# ----------------------------------------------------------------------------------------------------------------
def decide(call: ToolCall) -> Decision:
    t0 = time.perf_counter()
    st = S.get(call.session)
    st.calls += 1
    snap = STORE.current()
    ev = ENGINE.evaluate(call.agent, call.tool, dict(call.args), call.resource, call.action, st, snap, call.run_id)
    call.__dict__[_KEY] = {"ev": ev, "decide_ms": round((time.perf_counter() - t0) * 1000, 3)}
    ids = ",".join(ev.policy_ids)
    return Decision(ev.decision, f"{ev.reason()} [{ids}]"[:400])


def inspect(call: ToolCall, output: str) -> Inspection:
    t0 = time.perf_counter()
    st = S.get(call.session)
    snap = STORE.current()
    res = inspect_output(call.tool, call.resource, dict(call.args), output, st, snap)
    meta = call.__dict__.setdefault(_KEY, {})
    meta["inspect"] = res
    meta["inspect_ms"] = round((time.perf_counter() - t0) * 1000, 3)
    return Inspection(res.output, res.flag)


def on_error(call: ToolCall, stage: str, exc: Exception) -> Decision:
    """Per-tool failure mode: low-risk reads fail open (reported MONITOR), everything else fails closed."""
    try:
        snap = STORE.current()
        fm = snap.data["failure_mode"]
        cls = resource_info(call.resource, snap)["classification"]
        if call.action == "read" and snap.rank(cls) <= snap.rank(fm["fail_open_reads_up_to"]):
            return Decision("MONITOR", f"broker error in {stage} ({type(exc).__name__}); fail-open for {cls} read")
        return Decision(fm.get("default", "BLOCK"),
                        f"broker error in {stage} ({type(exc).__name__}); fail-closed for {call.action} on {cls}")
    finally:
        call.__dict__.setdefault(_KEY, {})["error"] = f"{stage}: {type(exc).__name__}: {exc}"


def record(call: ToolCall, event: dict) -> None:
    meta = call.__dict__.get(_KEY, {})
    ev: Evaluation | None = meta.get("ev")
    st = S.get(call.session)
    ins = meta.get("inspect")
    signals = [s.as_dict() for s in ev.signals] if ev else []
    if ins is not None and ins.flag:
        signals.append({"id": "injection_in_output", "decision": "MONITOR", "severity": "low", "detail": ins.flag,
                        "policy_id": "P-INJ-0", "findings": ins.findings})
    if call.agent == "unverified":
        signals.append({"id": "identity", "decision": "BLOCK", "severity": "high",
                        "detail": f"credential does not match claimed agent {event.get('claimed_agent')!r}",
                        "policy_id": "P-ID-1"})
    output = event.get("output") or ""
    preview = output[:300]
    try:
        sensitive_out = resource_info(call.resource, STORE.current())["classification"] in ("Confidential", "Restricted")
    except Exception:  # noqa: BLE001
        sensitive_out = True
    if sensitive_out or C.contains_secret_material(output):
        preview = "[withheld from the log: classified output; integrity via output_sha256]"
    cls = ev.classification if ev else ""
    if not cls and call.tool in load("tools"):
        try:
            cls = resource_info(call.resource, STORE.current())["classification"]
        except Exception:  # noqa: BLE001
            cls = ""
    rec = {
        "record_type": "tool_call",
        "run_id": call.run_id,
        "agent": call.agent,
        "tool": call.tool,
        "decision": event.get("decision"),
        "reason": event.get("reason") or "",
        "args": call.args,
        "resource": call.resource,
        "action": call.action,
        "classification": cls,
        "signals": signals,
        "policy_ids": ev.policy_ids if ev else (["P-ID-1"] if call.agent == "unverified" else []),
        "policy_version": ev.policy_ref if ev else STORE.current().ref,
        "risk_score": ev.risk_score if ev else (100 if call.agent == "unverified" else None),
        "trust_score": st.trust_score,
        "agent_trust": ENGINE.agent_trust.score(call.agent),
        "remediation": ev.remediation() if ev else ("Present a valid credential for the claimed agent."
                                                     if call.agent == "unverified" else ""),
        "executed": event.get("executed"),
        "approved": event.get("approved"),
        "is_error": event.get("is_error"),
        "output_sha256": hashlib.sha256(output.encode()).hexdigest(),
        "output_preview": preview,
        "decide_ms": meta.get("decide_ms"),
        "inspect_ms": meta.get("inspect_ms"),
    }
    if event.get("claimed_agent") is not None:
        rec["claimed_agent"] = event["claimed_agent"]
    if meta.get("error"):
        rec["hook_error"] = meta["error"]
    if event.get("flag"):
        rec["flag"] = event["flag"]
    otel.emit(AUDIT.append(json.loads(json.dumps(rec, default=str))))
