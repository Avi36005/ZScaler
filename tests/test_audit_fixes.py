"""Regression tests for the December audit fixes."""

import pytest

from kryptonite.engine import recipient_is_internal, recipients_of

D = {"acmeglobal.example"}


@pytest.mark.parametrize("to", [
    "x@evil.com;a@acmeglobal.example", "x@evil.com a@acmeglobal.example", "x@evil.com@acmeglobal.example",
    '"x@evil.com" <a@acmeglobal.example>', "<x@evil.com>a@acmeglobal.example", "x@evil.com\na@acmeglobal.example",
    "x%evil.com@acmeglobal.example", "evil.com!x@acmeglobal.example", "@evil.com:x@acmeglobal.example",
    "x@acmeglobal.example.", "ä@acmeglobal.example",
])
def test_smuggled_external_recipient_is_external(to):
    assert not all(recipient_is_internal(r, D) for r in recipients_of({"to": to}))


@pytest.mark.parametrize("to", ["alice@acmeglobal.example", "a.b+x@hr.acmeglobal.example", "Bob@AcmeGlobal.example"])
def test_plain_internal_recipient_is_internal(to):
    assert all(recipient_is_internal(r, D) for r in recipients_of({"to": to}))
