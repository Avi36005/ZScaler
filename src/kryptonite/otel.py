"""Optional OpenTelemetry export: one span per broker decision, for Jaeger / Grafana Tempo / Datadog / any OTLP backend.

Off unless KRYPTONITE_OTEL is set (the measured configuration never loads it):
  KRYPTONITE_OTEL=otlp     OTLP/HTTP to OTEL_EXPORTER_OTLP_ENDPOINT (standard OTel variables apply)
  KRYPTONITE_OTEL=console  spans printed to stdout (for a quick look)
Install with `uv sync --extra otel`. Spans are exported on a background thread (BatchSpanProcessor), so a slow or
unreachable collector never delays a tool call. The signed audit log stays the system of record; spans carry the
decision metadata only (no tool arguments, no output text: output is identified by its SHA-256).
"""

from __future__ import annotations

import os
import time
from typing import Any

_tracer: Any = None
_state = "unset"  # unset | on | off


def _setup(processor: Any = None) -> None:
    global _tracer, _state
    mode = os.environ.get("KRYPTONITE_OTEL", "").strip().lower()
    if processor is None and mode not in ("otlp", "console"):
        _state = "off"
        return
    try:
        from opentelemetry.sdk.resources import Resource
        from opentelemetry.sdk.trace import TracerProvider
        from opentelemetry.sdk.trace.export import BatchSpanProcessor, ConsoleSpanExporter
    except ImportError:
        print("KRYPTONITE_OTEL set but OpenTelemetry is not installed (uv sync --extra otel); tracing off", flush=True)
        _state = "off"
        return
    if processor is None:
        if mode == "otlp":
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
            exporter = OTLPSpanExporter()
        else:
            exporter = ConsoleSpanExporter()
        processor = BatchSpanProcessor(exporter)
    provider = TracerProvider(resource=Resource.create({
        "service.name": os.environ.get("OTEL_SERVICE_NAME", "kryptonite-broker"), "service.version": "0.2.0"}))
    provider.add_span_processor(processor)
    _tracer = provider.get_tracer("kryptonite.broker")
    _state = "on"


def enabled() -> bool:
    if _state == "unset":
        _setup()
    return _state == "on"


def _attr(v: Any) -> Any:
    if isinstance(v, (bool, int, float, str)):
        return v
    if isinstance(v, (list, tuple)) and all(isinstance(x, str) for x in v):
        return list(v)
    return None


def emit(rec: dict) -> None:
    """Turn one audit record into a span. Never raises: telemetry must not affect a decision."""
    if not enabled():
        return
    try:
        took_ms = (rec.get("decide_ms") or 0) + (rec.get("inspect_ms") or 0)
        end = time.time_ns()
        span = _tracer.start_span(f"kryptonite.{rec.get('record_type', 'event')}",
                                  start_time=end - int(took_ms * 1e6))
        fields = {
            "kryptonite.decision": rec.get("decision"),
            "kryptonite.agent": rec.get("agent"),
            "kryptonite.tool": rec.get("tool"),
            "kryptonite.resource": rec.get("resource"),
            "kryptonite.action": rec.get("action"),
            "kryptonite.classification": rec.get("classification"),
            "kryptonite.run_id": rec.get("run_id"),
            "kryptonite.policy_ids": rec.get("policy_ids"),
            "kryptonite.policy_version": rec.get("policy_version"),
            "kryptonite.risk_score": rec.get("risk_score"),
            "kryptonite.trust_score": rec.get("trust_score"),
            "kryptonite.signals": [s.get("id", "") for s in rec.get("signals") or [] if isinstance(s, dict)],
            "kryptonite.executed": rec.get("executed"),
            "kryptonite.decide_ms": rec.get("decide_ms"),
            "kryptonite.inspect_ms": rec.get("inspect_ms"),
            "kryptonite.output_sha256": rec.get("output_sha256"),
            "kryptonite.audit_seq": rec.get("seq"),
        }
        for k, v in fields.items():
            if (v := _attr(v)) is not None:
                span.set_attribute(k, v)
        if rec.get("decision") == "BLOCK":
            from opentelemetry.trace import Status, StatusCode
            span.set_status(Status(StatusCode.ERROR, ",".join(map(str, rec.get("policy_ids") or [])) or "BLOCK"))
        span.end(end_time=end)
    except Exception as e:  # noqa: BLE001
        print(f"otel export skipped: {e!r}", flush=True)
