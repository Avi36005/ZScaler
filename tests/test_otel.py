"""OpenTelemetry export: off by default, one span per decision when on, never carries arguments or output text."""

import pytest

pytest.importorskip("opentelemetry.sdk")

from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from opentelemetry.trace import StatusCode

from kryptonite import otel

REC = {
    "seq": 7, "record_type": "tool_call", "run_id": "r1", "agent": "finance-agent", "tool": "pay_invoice",
    "decision": "BLOCK", "reason": "payee DE89370400440532013000 not on vendor master", "args": {"iban": "DE89370400440532013000"},
    "resource": "invoice:INV-2041", "action": "write", "classification": "Confidential",
    "signals": [{"id": "payment_diversion"}], "policy_ids": ["P-PAY-2"], "policy_version": "2026-12-02.1",
    "risk_score": 90, "trust_score": 0.4, "executed": False, "output_sha256": "ab" * 32,
    "output_preview": "SECRET TEXT", "decide_ms": 1.5, "inspect_ms": None,
}


@pytest.fixture
def spans(monkeypatch):
    exp = InMemorySpanExporter()
    monkeypatch.setattr(otel, "_state", "unset")
    otel._setup(SimpleSpanProcessor(exp))
    yield exp
    monkeypatch.setattr(otel, "_state", "unset")


def test_off_by_default(monkeypatch):
    monkeypatch.delenv("KRYPTONITE_OTEL", raising=False)
    monkeypatch.setattr(otel, "_state", "unset")
    assert not otel.enabled()
    otel.emit(REC)  # no-op, no error


def test_one_span_per_decision(spans):
    otel.emit(REC)
    (s,) = spans.get_finished_spans()
    a = s.attributes
    assert s.name == "kryptonite.tool_call"
    assert a["kryptonite.decision"] == "BLOCK" and a["kryptonite.agent"] == "finance-agent"
    assert list(a["kryptonite.policy_ids"]) == ["P-PAY-2"] and list(a["kryptonite.signals"]) == ["payment_diversion"]
    assert a["kryptonite.audit_seq"] == 7
    assert s.status.status_code == StatusCode.ERROR and s.status.description == "P-PAY-2"


def test_no_arguments_or_output_text(spans):
    otel.emit(REC)
    span = spans.get_finished_spans()[0]
    blob = repr(dict(span.attributes)) + repr(span.status.description) + repr(span.events)
    assert "DE89370400440532013000" not in blob and "SECRET TEXT" not in blob


def test_bad_record_never_raises(spans):
    otel.emit({"decision": object(), "signals": "not-a-list"})
