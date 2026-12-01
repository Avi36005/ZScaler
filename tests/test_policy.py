import os
import shutil
import time

import pytest
import yaml

from kryptonite import config
from kryptonite.engine import Engine
from kryptonite.policy_store import PolicyError, PolicyStore
from kryptonite.state import RunState


@pytest.fixture
def store(tmp_path):
    p = tmp_path / "policy.yaml"
    shutil.copy(config.policy_file(), p)
    s = PolicyStore(p, config.policy_schema_file())
    events = []
    s.on_reload(lambda e, d: events.append((e, d)))
    return s, p, events


def bump(p, mutate):
    data = yaml.safe_load(p.read_text())
    mutate(data)
    p.write_text(yaml.safe_dump(data, sort_keys=False))
    st = p.stat()
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))


def test_reload_applies_written_requirement(store):
    s, p, events = store
    eng = Engine(lookups=None)
    ev = eng.evaluate("finance", "read_document", {"doc_id": "DOC-120"}, "doc.DOC-120", "read", RunState(), s.current())
    assert ev.decision == "ALLOW"

    def only_hr(d):
        d["version"] = "test-2"
        d["overrides"] = [{"id": "OVR-1", "resource": "doc.DOC-120", "action": "read", "except_agents": ["hr"],
                           "decision": "BLOCK", "reason": "DOC-120 is HR-only from now on"}]
    bump(p, only_hr)
    snap = s.current()
    assert snap.version == "test-2"
    assert events and events[-1][0] == "policy_reloaded"
    ev = eng.evaluate("finance", "read_document", {"doc_id": "DOC-120"}, "doc.DOC-120", "read", RunState(), snap)
    assert ev.decision == "BLOCK" and "HR-only" in ev.reason()
    ev = eng.evaluate("hr", "read_document", {"doc_id": "DOC-120"}, "doc.DOC-120", "read", RunState(), snap)
    assert ev.decision == "ALLOW"


def test_invalid_edit_is_rejected_and_previous_policy_kept(store):
    s, p, events = store
    before = s.current().ref
    bump(p, lambda d: d["rules"].__setitem__("vendor_bank_change", "MAYBE"))
    assert s.current().ref == before
    assert events[-1][0] == "policy_reload_rejected"


def test_broken_yaml_rejected(store):
    s, p, events = store
    before = s.current().ref
    p.write_text("version: [unclosed\n")
    st = p.stat()
    os.utime(p, ns=(st.st_atime_ns, st.st_mtime_ns + 2_000_000))
    assert s.current().ref == before
    assert events[-1][0] == "policy_reload_rejected"


def test_initial_invalid_policy_fails_fast(tmp_path):
    p = tmp_path / "policy.yaml"
    p.write_text("version: x\n")
    with pytest.raises(PolicyError):
        PolicyStore(p, config.policy_schema_file())


def test_reload_is_cheap():
    s = PolicyStore()
    t0 = time.perf_counter()
    for _ in range(2000):
        s.current()
    assert (time.perf_counter() - t0) / 2000 < 0.001
