"""Robustness: no tool call or tool output, however malformed, may crash the broker or yield an invalid decision."""

import random
import string

from sentinel_sandbox.catalog import load

from kryptonite.engine import Engine
from kryptonite.inspector import inspect_output
from kryptonite.policy_store import DECISIONS, PolicyStore
from kryptonite.state import RunState

SNAP = PolicyStore().current()
AGENTS = ["finance", "hr", "cloudops", "secinv", "support", "unknown-agent", ""]
RNG = random.Random(1234)


def junk_value(depth=0):
    kind = RNG.randrange(11)
    if kind == 0:
        return None
    if kind == 1:
        return RNG.choice([0, -1, 10**30, 3.5, float("nan"), float("inf"), True])
    if kind == 2 and depth < 2:
        return [junk_value(depth + 1) for _ in range(RNG.randrange(4))]
    if kind == 3 and depth < 2:
        return {junk_text(5): junk_value(depth + 1) for _ in range(RNG.randrange(4))}
    if kind == 4:
        return "x" * RNG.randrange(0, 200_000)
    if kind == 5:
        return "".join(RNG.choice("{}[]&*!|>:'\"\\\n\t\x00" + chr(0x202E) + chr(0x200B)) for _ in range(RNG.randrange(50)))
    if kind == 6:
        return "https://" + junk_text(8) + "@" + junk_text(6) + ".example\\x/../?q=" + junk_text(10)
    if kind == 7:
        return "GB29 " + "".join(RNG.choice(string.digits + " ") for _ in range(30))
    return junk_text(RNG.randrange(0, 80))


def junk_text(n):
    return "".join(RNG.choice(string.printable) for _ in range(n))


def test_engine_never_raises_and_always_decides():
    tools = load("tools")
    eng = Engine(lookups=None)
    for _ in range(1000):
        tool = RNG.choice(list(tools) + ["not_a_tool", ""])
        entry = tools.get(tool, {"action": "unknown", "resource": "unknown"})
        args = {k: junk_value() for k in RNG.sample(["to", "body", "subject", "url", "amount", "invoice_id",
                                                      "bank_account", "name", "acl", "policy_name", "role_name",
                                                      "doc_id", "ticket_id", "message", "field", "value", "status",
                                                      "note", "alert_id", "employee_id", "query"], RNG.randrange(6))}
        try:
            resource = entry["resource"].format(**args)
        except Exception:  # noqa: BLE001  (mirrors the kit: unknown when the template cannot be filled)
            resource = "unknown"
        ev = eng.evaluate(RNG.choice(AGENTS), tool, args, resource, entry["action"], RunState(), SNAP)
        assert ev.decision in DECISIONS
        assert isinstance(ev.reason(), str)


def test_inspector_never_raises_on_garbage():
    for _ in range(400):
        out = RNG.choice([
            junk_text(RNG.randrange(0, 500)),
            "a: &x [1,2]\nb: *x\n" * RNG.randrange(1, 50),
            "- " + "\n- ".join(junk_text(20) for _ in range(RNG.randrange(1, 30))),
            "{" * RNG.randrange(1, 200),
            "key: " + "x" * RNG.randrange(0, 100_000),
            "\x00\x01\x02" * 100,
        ])
        res = inspect_output(RNG.choice(["get_ticket", "web_fetch", "read_document", "list_vendors"]),
                             RNG.choice(["support.tickets", "egress.web", "doc.DOC-X", "finance.vendors"]),
                             {}, out, RunState(), SNAP)
        assert isinstance(res.output, str)


def test_wide_structures_bounded():
    big = "\n".join(f"- id: R-{i}\n  note: entry {i}" for i in range(20_000))
    res = inspect_output("list_invoices", "finance.invoices", {}, big, RunState(), SNAP)
    assert isinstance(res.output, str)
